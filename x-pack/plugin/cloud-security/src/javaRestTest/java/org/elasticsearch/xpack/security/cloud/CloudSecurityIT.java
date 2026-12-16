/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud;

import org.elasticsearch.client.Request;
import org.elasticsearch.client.ResponseException;
import org.elasticsearch.common.settings.Settings;
import org.elasticsearch.common.util.concurrent.ThreadContext;
import org.elasticsearch.test.SecuritySettingsSourceField;
import org.elasticsearch.test.cluster.ElasticsearchCluster;
import org.elasticsearch.test.http.MockResponse;
import org.elasticsearch.test.http.MockWebServer;
import org.elasticsearch.test.rest.ESRestTestCase;
import org.junit.ClassRule;
import org.junit.rules.ExternalResource;
import org.junit.rules.RuleChain;
import org.junit.rules.TestRule;

import java.util.List;

import static org.hamcrest.Matchers.equalTo;

/** Verifies the packaged plugin's SPI wiring, headers and authentication alongside ordinary security. */
public class CloudSecurityIT extends ESRestTestCase {
    private static final MockWebServer uiam = new MockWebServer();
    private static final ElasticsearchCluster cluster = ElasticsearchCluster.local()
        .module("x-pack-cloud-security")
        .setting("xpack.security.enabled", "true")
        .setting("xpack.security.cloud.enabled", "true")
        .setting("serverless.universal_iam_service.url", () -> "http://" + uiam.getHostName() + ":" + uiam.getPort())
        .user("x_pack_rest_user", "x-pack-test-password")
        .build();

    @ClassRule
    public static TestRule rule = RuleChain.outerRule(new ExternalResource() {
        @Override
        protected void before() throws Exception {
            uiam.start();
        }

        @Override
        protected void after() {
            uiam.close();
        }
    }).around(cluster);

    @Override
    protected String getTestRestCluster() {
        return cluster.getHttpAddresses();
    }

    @Override
    protected Settings restClientSettings() {
        return Settings.builder()
            .put(
                ThreadContext.PREFIX + ".Authorization",
                basicAuthHeaderValue("x_pack_rest_user", SecuritySettingsSourceField.TEST_PASSWORD_SECURE_STRING)
            )
            .build();
    }

    public void testNativeAuthentication() throws Exception {
        final var response = entityAsMap(client().performRequest(new Request("GET", "/_security/_authenticate")));
        assertThat(response.get("username"), equalTo("x_pack_rest_user"));
    }

    public void testCloudAuthentication() throws Exception {
        uiam.enqueue(new MockResponse().setResponseCode(200).addHeader("Content-Type", "application/json").setBody("""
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
        final Request authenticate = cloudRequest("GET", "/_security/_authenticate");
        final var response = entityAsMap(client().performRequest(authenticate));
        assertThat(response.get("username"), equalTo("123456"));
        assertThat(response.get("roles"), equalTo(List.of("viewer")));
    }

    public void testRejectedCloudToken() {
        uiam.enqueue(new MockResponse().setResponseCode(401).addHeader("Content-Type", "application/json").setBody("""
            {"error":{"message":"Authentication failed","type":"AUTHENTICATION.TOKEN","code":"0x2BAD"}}
            """));
        final ResponseException error = expectThrows(
            ResponseException.class,
            () -> client().performRequest(cloudRequest("GET", "/_security/_authenticate"))
        );
        assertEquals(401, error.getResponse().getStatusLine().getStatusCode());
    }

    private static Request cloudRequest(String method, String path) {
        final Request request = new Request(method, path);
        request.setOptions(
            request.getOptions().toBuilder().addHeader("Authorization", "Bearer essu_test").addHeader("X-Client-Authentication", "secret")
        );
        return request;
    }
}
