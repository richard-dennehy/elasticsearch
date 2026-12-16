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
import org.elasticsearch.test.rest.ESRestTestCase;
import org.junit.ClassRule;

import static org.hamcrest.Matchers.equalTo;

/** Shared Serverless configuration must not activate ECH authentication in a packaged node. */
public class CloudSecurityDisabledIT extends ESRestTestCase {
    @ClassRule
    public static ElasticsearchCluster cluster = ElasticsearchCluster.local()
        .module("x-pack-cloud-security")
        .setting("xpack.security.enabled", "true")
        .setting("serverless.universal_iam_service.enabled", "true")
        .setting("serverless.universal_iam_service.url", "http://127.0.0.1:1")
        .user("x_pack_rest_user", "x-pack-test-password")
        .build();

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

    public void testCloudTokenDoesNotContactUiam() {
        final Request request = new Request("GET", "/_security/_authenticate");
        request.setOptions(
            request.getOptions().toBuilder().addHeader("Authorization", "Bearer essu_test").addHeader("X-Client-Authentication", "secret")
        );
        final ResponseException error = expectThrows(ResponseException.class, () -> client().performRequest(request));
        // Contacting the unreachable UIAM endpoint would instead produce an internal error.
        assertEquals(401, error.getResponse().getStatusLine().getStatusCode());
    }
}
