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
package org.apache.logging.log4j.core.util;

import java.util.Arrays;
import java.util.Collection;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;

import static org.junit.Assert.assertEquals;

@RunWith(Parameterized.class)
public class TransformTest {

    private static final char replacement = '�';

    private final String input;
    private final String expectedEscapeHtmlTags;
    private final String expectedAppendEscapingCData;

    @Parameterized.Parameters
    public static Collection<Object[]> data() {
        return Arrays.asList(new Object[][]{
            // input, escapeHtmlTags, appendEscapingCData
            // Empty
            {"", "", ""},
            // characters that need to be escaped
            {"<\"Salt&Peppa'\">", "&lt;&quot;Salt&amp;Peppa&#39;&quot;&gt;", "<\"Salt&Peppa'\">"},
            // control character replaced with U+FFFD
            {"A" + (char) 0x01 + "B", "A" + replacement + "B", "A" + replacement + "B"},
            // standalone low surrogate replaced with U+FFFD
            {"low" + Character.MIN_SURROGATE + "surrogate", "low" + replacement + "surrogate", "low" + replacement + "surrogate"},
            {Character.MIN_SURROGATE + "low", replacement + "low", replacement + "low"},
            // standalone high surrogate replaced with U+FFFD
            {"high" + Character.MAX_SURROGATE + "surrogate", "high" + replacement + "surrogate", "high" + replacement + "surrogate"},
            {Character.MAX_SURROGATE + "high", replacement + "high", replacement + "high"},
            // FFFE and FFFF
            {"invalid￾chars", "invalid" + replacement + "chars", "invalid" + replacement + "chars"},
            {"invalid￿chars", "invalid" + replacement + "chars", "invalid" + replacement + "chars"},
            // whitespace characters are preserved
            {"tab\tnewline\ncr\r", "tab\tnewline\ncr\r", "tab\tnewline\ncr\r"},
            // character beyond BMP (emoji) preserved as surrogate pair
            {"emoji " + "😀" + " end", "emoji " + "😀" + " end", "emoji " + "😀" + " end"}
        });
    }

    public TransformTest(final String input, final String expectedEscapeHtmlTags, final String expectedAppendEscapingCData) {
        this.input = input;
        this.expectedEscapeHtmlTags = expectedEscapeHtmlTags;
        this.expectedAppendEscapingCData = expectedAppendEscapingCData;
    }

    @Test
    public void testEscapeHtmlTags() {
        final String actual = Transform.escapeHtmlTags(input);
        assertEquals(expectedEscapeHtmlTags, actual);
    }

    @Test
    public void testAppendEscapingCData() {
        final StringBuilder cdata = new StringBuilder();
        Transform.appendEscapingCData(cdata, input);
        assertEquals(expectedAppendEscapingCData, cdata.toString());
    }
}
