/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements. See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache license, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the license for the specific language governing permissions and
 * limitations under the license.
 */
package org.apache.logging.log4j.core.layout;

import java.util.Arrays;
import java.util.Collection;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;
import org.apache.logging.log4j.core.impl.ContextDataFactory;
import org.apache.logging.log4j.core.impl.Log4jLogEvent;
import org.apache.logging.log4j.message.SimpleMessage;
import org.apache.logging.log4j.spi.DefaultThreadContextStack;
import org.apache.logging.log4j.util.StringMap;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

@RunWith(Parameterized.class)
public class XmlLayoutJUnit5Test {

    @Parameterized.Parameters(name = "{index}: valid={1}")
    public static Collection<Object[]> data() {
        return Arrays.asList(new Object[][]{
            // input, valid XML 1.0
            {"\u0000", false},
            {"\u001F", false},
            // hi surrogate
            {"\uD800", false},
            // low surrogate
            {"\uDC00", false},
            // invalid chars
            {"￾", false},
            {"￿", false},
            {" ", true},
            {"A", true},
            // First character from supplementary plane
            {"𐐀", true},
            // Last character from supplementary plane
            {"􏿿", true}
        });
    }

    private final String xmlChars;
    private final boolean valid;

    public XmlLayoutJUnit5Test(final String xmlChars, final boolean valid) {
        this.xmlChars = xmlChars;
        this.valid = valid;
    }

    private static Log4jLogEvent createLogEventWithString(final String str) {
        final Marker marker = MarkerManager.getMarker("marker" + str);

        final RuntimeException thrown = new RuntimeException("thrown" + str);
        thrown.addSuppressed(new IllegalStateException("suppressed" + str));

        final StringMap contextData = ContextDataFactory.createContextData();
        contextData.putValue("mdcKey" + str, "mdcValue" + str);

        final DefaultThreadContextStack contextStack = new DefaultThreadContextStack(true);
        contextStack.clear();
        contextStack.push("contextStack" + str);

        final StackTraceElement source =
                new StackTraceElement("class" + str, "method" + str, "file" + str + ".java", 123);

        return Log4jLogEvent.newBuilder()
                .setLoggerName("logger" + str)
                .setMarker(marker)
                .setLoggerFqcn("fqcn" + str)
                .setLevel(Level.DEBUG)
                .setMessage(new SimpleMessage("message" + str))
                .setThrown(thrown)
                .setContextData(contextData)
                .setContextStack(contextStack)
                .setThreadName("thread" + str)
                .setSource(source)
                .setTimeMillis(1L)
                .build();
    }

    private String serialize() {
        final Log4jLogEvent event = createLogEventWithString(xmlChars);
        final AbstractJacksonLayout layout = XmlLayout.newBuilder()
                .setCompact(true)
                .setIncludeStacktrace(true)
                .setLocationInfo(true)
                .setProperties(true)
                .build();
        return layout.toSerializable(event);
    }

    @Test
    public void testInvalidXmlCharsAreSanitized() {
        if (valid) {
            return;
        }
        final String str = serialize();
        assertFalse(str, str.contains(xmlChars));
        assertTrue(str, str.contains("�"));
    }

    @Test
    public void testValidXmlCharsAreKept() {
        if (!valid) {
            return;
        }
        final String str = serialize();
        assertTrue(str, str.contains(xmlChars));
        assertFalse(str, str.contains("�"));
    }
}
