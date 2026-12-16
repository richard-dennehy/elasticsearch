/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud;

import org.elasticsearch.xpack.core.security.SecurityExtension;
import org.elasticsearch.xpack.core.security.authc.CustomAuthenticator;
import org.elasticsearch.xpack.security.cloud.authenticator.CloudAccessTokenAuthenticator;

import java.util.List;

/** Registers ECH access-token authentication without claiming Serverless's authenticator extension slot. */
public class CloudSecurityExtension implements SecurityExtension {
    private final CloudSecurityPlugin plugin;

    /** Exists for SPI validation; Elasticsearch injects the owning plugin at runtime. */
    public CloudSecurityExtension() {
        throw new IllegalStateException("The default no-arg constructor only exists for SPI validation");
    }

    /** Defers service lookup until authentication, after plugin component initialization. */
    public CloudSecurityExtension(CloudSecurityPlugin plugin) {
        this.plugin = plugin;
    }

    @Override
    public List<CustomAuthenticator> getCustomAuthenticators(SecurityComponents components) {
        if (plugin.enabled() == false) {
            // Even an empty list claims the single custom-authenticator provider slot in Security.
            return null;
        }
        return List.of(
            new CloudAccessTokenAuthenticator(plugin::service, components.threadPool(), components.telemetryProvider().getMeterRegistry())
        );
    }
}
