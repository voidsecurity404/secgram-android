/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import static org.junit.Assert.*;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class YaraTest {

    private static List<Yara.Match> scan(String rules, String data) {
        final Yara.Rules compiled = Yara.compile(rules);
        assertEquals(compiled.errors.toString(), 0, compiled.errors.size());
        return Yara.scan(compiled, data.getBytes(java.nio.charset.StandardCharsets.UTF_8), 10000);
    }

    // The expected results come from the official engine (yara-x).
    @Test
    public void sameResultsAsTheOfficialEngine() throws Exception {
        final JSONObject json = new JSONObject(IntelTest.resource("yara.json"));
        final List<String> wrong = new ArrayList<>();
        final JSONArray cases = json.getJSONArray("cases");
        for (int i = 0; i < cases.length(); ++i) {
            final JSONObject test = cases.getJSONObject(i);
            final Yara.Rules rules = Yara.compile(test.getString("rule"));
            if (!rules.errors.isEmpty()) {
                wrong.add(test.getString("rule") + " -> " + rules.errors);
                continue;
            }
            for (String name : new String[] { "a", "b", "c" }) {
                final byte[] data = PanicPin.unhex(json.getJSONObject("data").getString(name));
                final JSONObject expected = test.getJSONObject("expect").getJSONObject(name);
                final boolean matched = !Yara.scan(rules, data, 10000).isEmpty();
                if (matched != expected.getBoolean("match")) {
                    wrong.add(name + ": " + test.getString("rule") + " -> " + matched);
                } else if (expected.has("at")) {
                    final Yara.Scan scan = new Yara.Scan(data, Long.MAX_VALUE);
                    final Yara.Found found = scan.of(rules.rules.get(0).strings.get(0));
                    final JSONArray at = new JSONArray();
                    for (int k = 0; k < found.count; ++k) {
                        at.put(new JSONArray(new int[] { found.at[k], found.length[k] }));
                    }
                    if (!at.toString().equals(expected.getJSONArray("at").toString())) {
                        wrong.add(name + ": " + test.getString("rule") + "\n   " + at + "\n   " + expected.getJSONArray("at"));
                    }
                }
            }
        }
        assertTrue(cases.length() > 90);
        assertTrue(Finding.join("\n", wrong), wrong.isEmpty());
    }

    @Test
    public void wholeFilesOfRules() {
        final Yara.Rules rules = Yara.compile("/* head */ import \"pe\"\n"
            + "private rule Base { condition: filesize > 3 }\n"
            + "rule Good : tag1 tag2 { meta: author = \"x\" description = \"Плохой файл\" score = 75 bad = true strings: $ = \"evil\" $x = /to+p/ condition: Base and all of them }\n"
            + "rule Pe { condition: pe.is_dll() }\n"
            + "rule Broken { strings: $a = \"abc condition: $a }\n"
            + "rule Last { condition: Good and true } // end");
        assertEquals(rules.errors.toString(), 2, rules.errors.size());
        assertTrue(rules.errors.toString(), rules.errors.get(0).startsWith("Pe: строка 4") && rules.errors.get(1).startsWith("Broken: строка 5"));
        final List<Yara.Match> found = Yara.scan(rules, "evil.tooop".getBytes(), 1000);
        assertEquals(2, found.size());
        assertEquals("Good", found.get(0).rule);
        assertEquals("Плохой файл", found.get(0).description);
        assertEquals(Arrays.asList("$ @ 0x0", "$x @ 0x5"), found.get(0).strings);
        assertTrue(scan("global rule G { condition: filesize > 100 } rule R { condition: true }", "x").isEmpty());
    }

    @Test
    public void brokenRulesNeverHang() {
        final String good = "rule A { meta: a = 1 strings: $a = { 41 [1-2] ( 42 | 4? ) } $b = /a[b]c/i wide condition: for any i in (1..#a) : ( @a[i] > 1 ) or 2 of ($a, $b*) }";
        for (int i = 0; i < good.length(); ++i) {
            Yara.compile(good.substring(0, i));
            Yara.compile(good.substring(i));
            Yara.compile(good.substring(0, i) + "}" + good.substring(i));
        }
        assertTrue(Yara.compile("").rules.isEmpty());
        assertTrue(Yara.compile("не правило").errors.size() > 0);
    }

    @Test(timeout = 20000)
    public void largeFilesAndBorders() {
        final byte[] data = new byte[5_000_000];
        final byte[] word = "needle42".getBytes();
        final int[] places = { 0, (1 << 20) - 4, (1 << 20) - 4096 - 4, 3_333_333, data.length - 8 };
        for (int place : places) {
            System.arraycopy(word, 0, data, place, 8);
        }
        final Yara.Rules rules = Yara.compile("rule A { strings: $a = /needle\\d+/ $b = \"needle42\" $c = { 6E 65 65 64 6C 65 } condition: #a == 5 and #b == 5 and #c == 5 and @a[3] == 1048572 }");
        assertEquals(1, Yara.scan(rules, data, 20000).size());
        try {
            Yara.scan(Yara.compile("rule A { strings: $a = \"x\" xor condition: #a == 1 }"), data, -1);
            fail();
        } catch (Yara.TimeoutException expected) {
        }
    }
}
