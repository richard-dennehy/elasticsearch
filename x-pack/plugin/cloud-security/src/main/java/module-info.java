/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import org.elasticsearch.xpack.core.security.SecurityExtension;
import org.elasticsearch.xpack.security.cloud.CloudSecurityExtension;

module org.elasticsearch.cloud.security {
    requires org.elasticsearch.server;
    requires org.elasticsearch.base;
    requires org.apache.lucene.core;
    requires org.elasticsearch.xcontent;
    requires org.elasticsearch.logging;
    requires org.elasticsearch.xcore;
    requires org.elasticsearch.security;
    requires org.elasticsearch.sslconfig;
    requires org.apache.logging.log4j;
    requires org.apache.httpcomponents.client5.httpclient5;
    requires org.apache.httpcomponents.core5.httpcore5;
    requires org.apache.httpcomponents.core5.httpcore5.h2;

    exports org.elasticsearch.xpack.security.cloud to org.elasticsearch.server, org.elasticsearch.internal.security;
    exports org.elasticsearch.xpack.security.cloud.uiam to org.elasticsearch.internal.security;
    exports org.elasticsearch.xpack.security.cloud.model to org.elasticsearch.internal.security;
    exports org.elasticsearch.xpack.security.cloud.response to org.elasticsearch.internal.security;
    exports org.elasticsearch.xpack.security.cloud.authenticator to org.elasticsearch.internal.security;

    provides SecurityExtension with CloudSecurityExtension;
}
