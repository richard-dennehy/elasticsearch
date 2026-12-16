/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud;

import org.apache.lucene.util.SetOnce;
import org.elasticsearch.common.settings.Setting;
import org.elasticsearch.common.settings.Settings;
import org.elasticsearch.plugins.ActionPlugin;
import org.elasticsearch.plugins.ExtensiblePlugin;
import org.elasticsearch.plugins.Plugin;
import org.elasticsearch.rest.RestHeaderDefinition;
import org.elasticsearch.xpack.core.XPackSettings;
import org.elasticsearch.xpack.core.security.authc.RealmConfig;
import org.elasticsearch.xpack.security.cloud.uiam.UniversalIamClient;
import org.elasticsearch.xpack.security.cloud.uiam.UniversalIamService;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Set;

/**
 * Owns shared UIAM settings and optional ECH authentication wiring. Serverless uses the shared
 * implementation with its own service lifecycle and leaves ECH authentication disabled.
 */
public class CloudSecurityPlugin extends Plugin implements ActionPlugin, ExtensiblePlugin {
    /** Enables ECH wiring independently of Serverless authentication. */
    public static final Setting<Boolean> ENABLED = Setting.boolSetting("xpack.security.cloud.enabled", false, Setting.Property.NodeScope);

    private final boolean enabled;
    private final SetOnce<UniversalIamService> service = new SetOnce<>();
    private UniversalIamClient client;

    /** Creates the ECH integration only when both cloud authentication and security are enabled. */
    public CloudSecurityPlugin(Settings settings) {
        enabled = ENABLED.get(settings) && XPackSettings.SECURITY_ENABLED.get(settings);
    }

    @Override
    public Collection<?> createComponents(PluginServices services) {
        if (enabled == false) {
            return List.of();
        }
        final Settings settings = services.environment().settings();
        client = new UniversalIamClient(
            settings,
            services.threadPool().getThreadContext(),
            services.environment(),
            services.resourceWatcherService()
        );
        service.set(
            new UniversalIamService(
                settings,
                client,
                services.threadPool(),
                // TODO Replace the proof-of-concept project and realm identities with ECH configuration.
                () -> new IamProjectResource("projectId", "1", "elasticsearch"),
                () -> new RealmConfig.RealmIdentifier("saml", "elastic-cloud"),
                Set::of
            )
        );
        return List.of();
    }

    boolean enabled() {
        return enabled;
    }

    UniversalIamService service() {
        final UniversalIamService result = service.get();
        if (result == null) {
            throw new IllegalStateException("ECH UIAM service has not been initialized");
        }
        return result;
    }

    @Override
    public List<Setting<?>> getSettings() {
        final List<Setting<?>> settings = new ArrayList<>(CloudAuthenticationSettings.getSettings());
        settings.add(ENABLED);
        return settings;
    }

    @Override
    public Collection<RestHeaderDefinition> getRestHeaders() {
        // Serverless also uses this header while ECH authentication is disabled.
        return List.of(new RestHeaderDefinition(CloudAuthenticationFields.CLIENT_AUTHENTICATION_HEADER, false));
    }

    @Override
    public void close() throws IOException {
        if (client != null) {
            client.close();
        }
    }
}
