/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud;

import org.elasticsearch.action.support.PlainActionFuture;
import org.elasticsearch.common.settings.SecureString;
import org.elasticsearch.common.settings.Settings;
import org.elasticsearch.env.TestEnvironment;
import org.elasticsearch.plugins.Plugin;
import org.elasticsearch.telemetry.TelemetryProvider;
import org.elasticsearch.test.ESTestCase;
import org.elasticsearch.test.http.MockResponse;
import org.elasticsearch.test.http.MockWebServer;
import org.elasticsearch.threadpool.TestThreadPool;
import org.elasticsearch.threadpool.ThreadPool;
import org.elasticsearch.watcher.ResourceWatcherService;
import org.elasticsearch.xpack.core.security.SecurityExtension;
import org.elasticsearch.xpack.core.security.authc.Authentication;
import org.elasticsearch.xpack.core.security.authc.AuthenticationResult;
import org.elasticsearch.xpack.security.cloud.authenticator.CloudAccessTokenAuthenticator;
import org.elasticsearch.xpack.security.cloud.model.CloudAccessToken;

import java.util.concurrent.TimeUnit;

import static org.hamcrest.Matchers.arrayContaining;
import static org.hamcrest.Matchers.instanceOf;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** Exercises the ECH activation boundary and authentication through the plugin-owned HTTP client. */
public class CloudSecurityPluginTests extends ESTestCase {
    public void testServerlessFlagDoesNotEnableEch() throws Exception {
        final Settings settings = Settings.builder()
            .put(CloudAuthenticationSettings.UNIVERSAL_IAM_SERVICE_ENABLED_SETTING.getKey(), true)
            .build();
        try (CloudSecurityPlugin plugin = new CloudSecurityPlugin(settings)) {
            assertFalse(plugin.enabled());
            assertNull(new CloudSecurityExtension(plugin).getCustomAuthenticators(null));
            // Disabled wiring must not consult node services or construct an HTTP client.
            assertTrue(plugin.createComponents(null).isEmpty());
            assertTrue(plugin.getSettings().contains(CloudSecurityPlugin.ENABLED));
            assertTrue(plugin.getSettings().contains(CloudAuthenticationSettings.UNIVERSAL_IAM_SERVICE_URL_SETTING));
            assertEquals(1, plugin.getRestHeaders().size());
        }
    }

    public void testDisabledByDefault() throws Exception {
        try (CloudSecurityPlugin plugin = new CloudSecurityPlugin(Settings.EMPTY)) {
            assertNull(new CloudSecurityExtension(plugin).getCustomAuthenticators(null));
            assertTrue(plugin.createComponents(null).isEmpty());
        }
    }

    public void testSecurityDisabled() throws Exception {
        final Settings settings = Settings.builder()
            .put(CloudSecurityPlugin.ENABLED.getKey(), true)
            .put("xpack.security.enabled", false)
            .build();
        try (CloudSecurityPlugin plugin = new CloudSecurityPlugin(settings)) {
            assertNull(new CloudSecurityExtension(plugin).getCustomAuthenticators(null));
            assertTrue(plugin.createComponents(null).isEmpty());
        }
    }

    public void testAccessTokenAuthentication() throws Exception {
        final ThreadPool threadPool = new TestThreadPool(getTestName());
        try (MockWebServer server = new MockWebServer()) {
            server.start();
            final Settings settings = Settings.builder()
                .put("path.home", createTempDir())
                .put("node.name", "ech-test")
                .put(CloudSecurityPlugin.ENABLED.getKey(), true)
                .put(
                    CloudAuthenticationSettings.UNIVERSAL_IAM_SERVICE_URL_SETTING.getKey(),
                    "http://" + server.getHostName() + ":" + server.getPort()
                )
                .build();
            try (
                ResourceWatcherService watcher = new ResourceWatcherService(settings, threadPool);
                CloudSecurityPlugin plugin = new CloudSecurityPlugin(settings)
            ) {
                // These service containers expose many unrelated node services; use real dependencies for the UIAM path.
                final SecurityExtension.SecurityComponents securityComponents = mock(SecurityExtension.SecurityComponents.class);
                when(securityComponents.threadPool()).thenReturn(threadPool);
                when(securityComponents.telemetryProvider()).thenReturn(TelemetryProvider.NOOP);
                final var authenticators = new CloudSecurityExtension(plugin).getCustomAuthenticators(securityComponents);
                assertEquals(1, authenticators.size());
                assertThat(authenticators.getFirst(), instanceOf(CloudAccessTokenAuthenticator.class));
                // Security creates authenticators before the extending plugin creates its components.
                final Plugin.PluginServices services = mock(Plugin.PluginServices.class);
                when(services.environment()).thenReturn(TestEnvironment.newEnvironment(settings));
                when(services.threadPool()).thenReturn(threadPool);
                when(services.resourceWatcherService()).thenReturn(watcher);
                plugin.createComponents(services);
                server.enqueue(new MockResponse().setResponseCode(200).addHeader("Content-Type", "application/json").setBody("""
                    {
                      "type": "user",
                      "user_id": "123456",
                      "email": "user@example.com",
                      "first_name": "Cloud",
                      "last_name": "User",
                      "organization_id": "1",
                      "contexts": [{
                        "project_id": "projectId",
                        "project_organization_id": "1",
                        "project_type": "elasticsearch",
                        "application_roles": ["viewer"]
                      }]
                    }
                    """));
                try (CloudAccessToken token = new CloudAccessToken(new SecureString("essu_test"), new SecureString("secret"))) {
                    final PlainActionFuture<AuthenticationResult<Authentication>> future = new PlainActionFuture<>();
                    authenticators.getFirst().authenticate(token, future);
                    final var result = future.actionGet();
                    assertTrue(result.isAuthenticated());
                    assertEquals("123456", result.getValue().getEffectiveSubject().getUser().principal());
                    assertThat(result.getValue().getEffectiveSubject().getUser().roles(), arrayContaining("viewer"));
                }
            }
        } finally {
            ThreadPool.terminate(threadPool, 10, TimeUnit.SECONDS);
        }
    }
}
