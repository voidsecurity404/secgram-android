/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

// YARA rules in plain Java: text, hex and regular expression strings and
// the usual conditions. Modules (pe, math…) and external variables are not
// supported: such rules are reported and skipped, never silently ignored.
final class Yara {

    static final class Rule {
        String name = "";
        boolean isPrivate;
        boolean isGlobal;
        final Map<String, String> meta = new LinkedHashMap<>();
        final List<Str> strings = new ArrayList<>();
        Node condition;
    }

    static final class Rules {
        final List<Rule> rules = new ArrayList<>();
        final List<String> errors = new ArrayList<>();
    }

    static final class Match {
        String rule = "";
        String description = "";
        final List<String> strings = new ArrayList<>();
    }

    static final class TimeoutException extends RuntimeException {
        TimeoutException() {
            super("проверка YARA прервана: слишком долго");
        }
    }

    private static final int MAX_MATCHES = 100000;
    private static final int WINDOW = 1 << 20;
    private static final int OVERLAP = 1 << 13;

    private Yara() {
    }

    // -------------------------------------------------------------- Strings

    static final class Str {
        String id = "";
        byte[] text;       // Text string.
        HexNode[] hex;     // Hex string.
        Pattern regex;
        boolean nocase;
        boolean wide;
        boolean ascii;
        boolean fullword;
        int xorFrom = -1;
        int xorTo = -1;
    }

    // One element of a hex string.
    static final class HexNode {
        int value;
        int mask = 255;
        boolean negated;
        int from = -1;             // A jump [from-to].
        int to;
        List<HexNode[]> choices;   // Alternatives (a|b).
    }

    static final class Found {
        int[] at = new int[16];
        int[] length = new int[16];
        int count;

        void add(int offset, int size) {
            if (count >= MAX_MATCHES) {
                return;
            }
            if (count == at.length) {
                at = Arrays.copyOf(at, count * 2);
                length = Arrays.copyOf(length, count * 2);
            }
            at[count] = offset;
            length[count++] = size;
        }

        // By offset, every offset once.
        void sort() {
            final long[] keys = new long[count];
            for (int i = 0; i < count; ++i) {
                keys[i] = (long) at[i] << 32 | length[i];
            }
            Arrays.sort(keys);
            int n = 0;
            for (long key : keys) {
                final int offset = (int) (key >> 32);
                if (n > 0 && at[n - 1] == offset) {
                    length[n - 1] = (int) key;
                } else {
                    at[n] = offset;
                    length[n++] = (int) key;
                }
            }
            count = n;
        }
    }

    // ----------------------------------------------------------- Conditions

    interface Node {
        Object eval(Scan scan); // Long, Boolean or null (undefined).
    }

    private static boolean truth(Object value) {
        return value instanceof Boolean ? (Boolean) value : value instanceof Long && (Long) value != 0;
    }

    static final class Scan {
        final byte[] data;
        final long deadline;
        Rule rule;
        final Map<Str, Found> found = new HashMap<>();
        final Map<String, Boolean> results = new HashMap<>();
        final Map<String, Long> variables = new HashMap<>();
        Str current; // $ inside of "for … of".

        Scan(byte[] data, long deadline) {
            this.data = data;
            this.deadline = deadline;
        }

        void tick() {
            if (System.currentTimeMillis() > deadline) {
                throw new TimeoutException();
            }
        }

        Found of(Str str) {
            Found result = found.get(str);
            if (result == null) {
                result = search(str, this);
                found.put(str, result);
            }
            return result;
        }
    }

    private static int lower(int b) {
        return b >= 'A' && b <= 'Z' ? b + 32 : b;
    }

    private static boolean alnum(int b) {
        return b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z';
    }

    private static boolean fullword(byte[] data, int at, int length, boolean wide, int key) {
        if (wide) {
            return !(at >= 2 && (data[at - 1] & 255 ^ key) == 0 && alnum(data[at - 2] & 255 ^ key))
                && !(at + length + 1 < data.length && (data[at + length + 1] & 255 ^ key) == 0 && alnum(data[at + length] & 255 ^ key));
        }
        return !(at > 0 && alnum(data[at - 1] & 255 ^ key)) && !(at + length < data.length && alnum(data[at + length] & 255 ^ key));
    }

    private static void searchText(byte[] data, byte[] needle, Str str, boolean wide, int key, Found out, Scan scan) {
        final int n = needle.length;
        final int first = str.nocase ? lower(needle[0] & 255) : needle[0] & 255 ^ key;
        for (int i = 0; i + n <= data.length; ++i) {
            if ((i & 0xfffff) == 0) {
                scan.tick();
            }
            final int b = data[i] & 255;
            if ((str.nocase ? lower(b) : b) != first) {
                continue;
            }
            int k = 1;
            if (str.nocase) {
                while (k < n && lower(data[i + k] & 255) == lower(needle[k] & 255)) {
                    ++k;
                }
            } else {
                while (k < n && (data[i + k] & 255) == (needle[k] & 255 ^ key)) {
                    ++k;
                }
            }
            if (k == n && (!str.fullword || fullword(data, i, n, wide, key))) {
                out.add(i, n);
            }
        }
    }

    // Returns the end of the match or -1.
    private static int hexMatch(byte[] data, int at, HexNode[] nodes, int index, HexNode[] next, int[] budget) {
        for (int i = index; i < nodes.length; ++i) {
            if (--budget[0] < 0) {
                return -1;
            }
            final HexNode node = nodes[i];
            if (node.choices != null) {
                final HexNode[] rest = concat(Arrays.copyOfRange(nodes, i + 1, nodes.length), next);
                for (HexNode[] choice : node.choices) {
                    final int end = hexMatch(data, at, choice, 0, rest, budget);
                    if (end >= 0) {
                        return end;
                    }
                }
                return -1;
            }
            if (node.from >= 0) {
                for (int skip = node.from; skip <= node.to && at + skip <= data.length; ++skip) {
                    final int end = hexMatch(data, at + skip, nodes, i + 1, next, budget);
                    if (end >= 0) {
                        return end;
                    }
                }
                return -1;
            }
            if (at >= data.length || ((data[at] & node.mask) == node.value) == node.negated) {
                return -1;
            }
            ++at;
        }
        return next.length == 0 ? at : hexMatch(data, at, next, 0, new HexNode[0], budget);
    }

    private static HexNode[] concat(HexNode[] a, HexNode[] b) {
        final HexNode[] result = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }

    private static void searchRegex(byte[] data, Str str, Found out, Scan scan) {
        for (int start = 0; start < data.length || start == 0; start += WINDOW - OVERLAP) {
            scan.tick();
            final int size = Math.min(WINDOW, data.length - start);
            final boolean last = start + size >= data.length;
            // Matches near the borders are found by the neighbour window.
            final int from = start == 0 ? 0 : OVERLAP / 2;
            final int till = last ? size : size - OVERLAP / 2;
            if (str.ascii) {
                regexWindow(new String(data, start, size, StandardCharsets.ISO_8859_1), data, start, from, till, 1, str, out, scan);
            }
            if (str.wide) {
                for (int odd = 0; odd < 2; ++odd) {
                    final char[] chars = new char[Math.max(0, (size - odd) / 2)];
                    for (int i = 0; i < chars.length; ++i) {
                        chars[i] = (char) (data[start + odd + 2 * i] & 255 | (data[start + odd + 2 * i + 1] & 255) << 8);
                    }
                    regexWindow(new String(chars), data, start + odd, from / 2, (till + 1) / 2, 2, str, out, scan);
                }
            }
            if (last) {
                break;
            }
        }
    }

    private static void regexWindow(String text, byte[] data, int start, int from, int till, int width, Str str, Found out, Scan scan) {
        final Matcher m = str.regex.matcher(text);
        int at = from;
        int steps = 0;
        while (at <= text.length() && m.find(at) && m.start() < Math.max(till, 1) && out.count < MAX_MATCHES) {
            if ((++steps & 1023) == 0) {
                scan.tick();
            }
            at = m.start() + 1;
            boolean ok = m.end() > m.start();
            for (int i = m.start(); width == 2 && ok && i < m.end(); ++i) {
                ok = text.charAt(i) < 256;
            }
            if (ok && (!str.fullword || fullword(data, start + m.start() * width, (m.end() - m.start()) * width, width == 2, 0))) {
                out.add(start + m.start() * width, (m.end() - m.start()) * width);
            }
        }
    }

    private static Found search(Str str, Scan scan) {
        scan.tick();
        final Found result = new Found();
        final byte[] data = scan.data;
        if (str.text != null) {
            final byte[] wide = new byte[str.text.length * 2];
            for (int i = 0; i < str.text.length; ++i) {
                wide[2 * i] = str.text[i];
            }
            for (int key = Math.max(0, str.xorFrom); key <= Math.max(0, str.xorTo); ++key) {
                if (str.ascii) {
                    searchText(data, str.text, str, false, key, result, scan);
                }
                if (str.wide) {
                    searchText(data, wide, str, true, key, result, scan);
                }
            }
        } else if (str.hex != null) {
            final HexNode first = str.hex[0];
            final boolean quick = first.choices == null && first.from < 0 && !first.negated;
            for (int i = 0; i < data.length; ++i) {
                if ((i & 0xffff) == 0) {
                    scan.tick();
                }
                if (quick && (data[i] & first.mask) != first.value) {
                    continue;
                }
                final int end = hexMatch(data, i, str.hex, 0, new HexNode[0], new int[] { 200000 });
                if (end > i) {
                    result.add(i, end - i);
                }
            }
        } else {
            searchRegex(data, str, result, scan);
        }
        result.sort();
        return result;
    }

    // --------------------------------------------------------------- Parser

    private static final class ParseException extends Exception {
        ParseException(String text) {
            super(text);
        }
    }

    private static final class Parser {
        final String s;
        int at;
        Rule rule;
        final Map<String, Rule> known;
        final List<String> variables = new ArrayList<>();
        boolean insideFor;

        Parser(String s, Map<String, Rule> known) {
            this.s = s;
            this.known = known;
        }

        int line() {
            int result = 1;
            for (int i = 0; i < Math.min(at, s.length()); ++i) {
                if (s.charAt(i) == '\n') {
                    ++result;
                }
            }
            return result;
        }

        ParseException error(String text) {
            return new ParseException("строка " + line() + ": " + text);
        }

        void space() throws ParseException {
            while (at < s.length()) {
                final char c = s.charAt(at);
                if (Character.isWhitespace(c) || c == '\uFEFF') {
                    ++at;
                } else if (s.startsWith("//", at)) {
                    final int end = s.indexOf('\n', at);
                    at = end < 0 ? s.length() : end;
                } else if (s.startsWith("/*", at)) {
                    final int end = s.indexOf("*/", at + 2);
                    if (end < 0) {
                        throw error("незакрытый комментарий");
                    }
                    at = end + 2;
                } else {
                    return;
                }
            }
        }

        boolean peek(String token) throws ParseException {
            space();
            if (!s.startsWith(token, at)) {
                return false;
            }
            final char last = token.charAt(token.length() - 1);
            final int end = at + token.length();
            return !(Character.isLetterOrDigit(last) && end < s.length() && (Character.isLetterOrDigit(s.charAt(end)) || s.charAt(end) == '_'));
        }

        boolean take(String token) throws ParseException {
            if (peek(token)) {
                at += token.length();
                return true;
            }
            return false;
        }

        void need(String token) throws ParseException {
            if (!take(token)) {
                throw error("ожидалось «" + token + "»");
            }
        }

        String word() throws ParseException {
            space();
            final int start = at;
            while (at < s.length() && (Character.isLetterOrDigit(s.charAt(at)) || s.charAt(at) == '_')) {
                ++at;
            }
            if (start == at) {
                throw error("ожидалось имя");
            }
            return s.substring(start, at);
        }

        byte[] quoted() throws ParseException {
            space();
            if (at >= s.length() || s.charAt(at) != '"') {
                throw error("ожидалась строка в кавычках");
            }
            ++at;
            final java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            while (true) {
                if (at >= s.length() || s.charAt(at) == '\n') {
                    throw error("незакрытая кавычка");
                }
                final int c = s.codePointAt(at);
                at += Character.charCount(c);
                if (c == '"') {
                    return out.toByteArray();
                }
                if (c != '\\') {
                    final byte[] bytes = new String(Character.toChars(c)).getBytes(StandardCharsets.UTF_8);
                    out.write(bytes, 0, bytes.length);
                    continue;
                }
                final char e = at < s.length() ? s.charAt(at++) : 0;
                switch (e) {
                    case 'n': out.write('\n'); break;
                    case 't': out.write('\t'); break;
                    case 'r': out.write('\r'); break;
                    case '\\': out.write('\\'); break;
                    case '"': out.write('"'); break;
                    case 'x':
                        try {
                            out.write(Integer.parseInt(s.substring(at, at + 2), 16));
                        } catch (RuntimeException x) {
                            throw error("неверный \\x в строке");
                        }
                        at += 2;
                        break;
                    default:
                        throw error("неизвестная последовательность \\" + e);
                }
            }
        }

        // ---- rule

        Rule parseRule() throws ParseException {
            rule = new Rule();
            while (true) {
                if (take("private")) {
                    rule.isPrivate = true;
                } else if (take("global")) {
                    rule.isGlobal = true;
                } else {
                    break;
                }
            }
            need("rule");
            rule.name = word();
            if (take(":")) {
                while (!peek("{")) {
                    word();
                }
            }
            need("{");
            if (take("meta")) {
                need(":");
                while (!peek("strings") && !peek("condition")) {
                    final String name = word();
                    need("=");
                    space();
                    if (at < s.length() && s.charAt(at) == '"') {
                        rule.meta.put(name, new String(quoted(), StandardCharsets.UTF_8));
                    } else {
                        take("-");
                        rule.meta.put(name, word());
                    }
                }
            }
            if (take("strings")) {
                need(":");
                while (peek("$")) {
                    parseString();
                }
            }
            need("condition");
            need(":");
            rule.condition = or();
            need("}");
            return rule;
        }

        void parseString() throws ParseException {
            need("$");
            final Str str = new Str();
            final int start = at;
            while (at < s.length() && (Character.isLetterOrDigit(s.charAt(at)) || s.charAt(at) == '_')) {
                ++at;
            }
            str.id = "$" + s.substring(start, at);
            for (Str other : rule.strings) {
                if (!str.id.equals("$") && other.id.equals(str.id)) {
                    throw error("повтор строки " + str.id);
                }
            }
            need("=");
            space();
            final char c = at < s.length() ? s.charAt(at) : 0;
            String source = null;
            int flags = 0;
            if (c == '"') {
                str.text = quoted();
                if (str.text.length == 0) {
                    throw error("пустая строка " + str.id);
                }
            } else if (c == '{') {
                ++at;
                str.hex = hex("}");
                need("}");
                if (str.hex.length == 0) {
                    throw error("пустая hex-строка " + str.id);
                }
            } else if (c == '/') {
                source = regexSource();
                while (at < s.length() && (s.charAt(at) == 'i' || s.charAt(at) == 's')) {
                    flags |= s.charAt(at++) == 'i' ? Pattern.CASE_INSENSITIVE : Pattern.DOTALL;
                }
            } else {
                throw error("ожидалась строка, {hex} или /regex/");
            }
            while (true) {
                if (take("nocase")) {
                    str.nocase = true;
                } else if (take("wide")) {
                    str.wide = true;
                } else if (take("ascii")) {
                    str.ascii = true;
                } else if (take("fullword")) {
                    str.fullword = true;
                } else if (take("private")) {
                    continue;
                } else if (take("xor")) {
                    str.xorFrom = 0;
                    str.xorTo = 255;
                    if (take("(")) {
                        str.xorFrom = str.xorTo = (int) number();
                        if (take("-")) {
                            str.xorTo = (int) number();
                        }
                        need(")");
                    }
                    if (str.xorFrom < 0 || str.xorTo > 255 || str.xorFrom > str.xorTo) {
                        throw error("неверный диапазон xor");
                    }
                } else if (peek("base64") || peek("base64wide")) {
                    throw error("base64 не поддерживается");
                } else {
                    break;
                }
            }
            str.ascii |= !str.wide;
            if (str.xorFrom >= 0 && (str.nocase || str.text == null)) {
                throw error("xor нельзя сочетать с nocase и regex");
            }
            if (source != null) {
                try {
                    str.regex = Pattern.compile(source, flags | Pattern.UNIX_LINES | (str.nocase ? Pattern.CASE_INSENSITIVE : 0));
                } catch (Exception e) {
                    throw error("неверное выражение " + str.id);
                }
            }
            rule.strings.add(str);
        }

        // Between slashes, in the Java syntax.
        String regexSource() throws ParseException {
            ++at;
            final StringBuilder b = new StringBuilder();
            boolean inClass = false;
            while (true) {
                if (at >= s.length() || s.charAt(at) == '\n') {
                    throw error("незакрытое выражение");
                }
                final char c = s.charAt(at++);
                if (c == '\\' && at < s.length()) {
                    final char e = s.charAt(at++);
                    switch (e) {
                        case '/': b.append('/'); break;
                        // On Android these also match non-English letters.
                        case 'w': b.append(inClass ? "A-Za-z0-9_" : "[A-Za-z0-9_]"); break;
                        case 'W': b.append(inClass ? "\\x00-/:-@\\[-\\^`{-\\xff" : "[^A-Za-z0-9_]"); break;
                        case 'd': b.append(inClass ? "0-9" : "[0-9]"); break;
                        case 'D': b.append(inClass ? "\\x00-/:-\\xff" : "[^0-9]"); break;
                        case 's': b.append(inClass ? " \\t\\r\\n\\x0b\\f" : "[ \\t\\r\\n\\x0b\\f]"); break;
                        case 'S': b.append(inClass ? "\\x00-\\x08\\x0e-\\x1f!-\\xff" : "[^ \\t\\r\\n\\x0b\\f]"); break;
                        case 'b': b.append("(?:(?<=[A-Za-z0-9_])(?![A-Za-z0-9_])|(?<![A-Za-z0-9_])(?=[A-Za-z0-9_]))"); break;
                        case 'B': b.append("(?:(?<=[A-Za-z0-9_])(?=[A-Za-z0-9_])|(?<![A-Za-z0-9_])(?![A-Za-z0-9_]))"); break;
                        default: b.append('\\').append(e); break;
                    }
                } else if (c == '/' && !inClass) {
                    return b.toString();
                } else if (c == '/') {
                    b.append('/');
                } else if (c == '[') {
                    b.append(inClass ? "\\[" : "[");
                    if (!inClass && at < s.length()) {
                        inClass = true;
                        if (s.charAt(at) == '^') {
                            b.append('^');
                            ++at;
                        }
                        if (at < s.length() && s.charAt(at) == ']') {
                            b.append("\\]");
                            ++at;
                        }
                    }
                } else if (c == ']' && inClass) {
                    inClass = false;
                    b.append(']');
                } else if (c == '&' && inClass) {
                    b.append("\\&");
                } else if (c == '$' && !inClass) {
                    b.append("\\z");
                } else if (c == '{' && !inClass && !s.substring(at, Math.min(s.length(), at + 12)).matches("(?s)\\d*,?\\d*\\}.*")) {
                    b.append("\\{");
                } else if (c == '{' && s.startsWith(",", at)) {
                    b.append("{0"); // {,5} is not known to Java.
                } else if (c > 127) {
                    for (byte x : String.valueOf(c).getBytes(StandardCharsets.UTF_8)) {
                        b.append(String.format(Locale.US, "\\x%02x", x & 255));
                    }
                } else {
                    b.append(c);
                }
            }
        }

        HexNode[] hex(String end) throws ParseException {
            final List<HexNode> result = new ArrayList<>();
            while (!peek(end) && !peek("|") && !peek(")")) {
                final HexNode node = new HexNode();
                if (take("(")) {
                    node.choices = new ArrayList<>();
                    do {
                        node.choices.add(hex(")"));
                    } while (take("|"));
                    need(")");
                } else if (take("[")) {
                    space();
                    node.from = peek("-") ? 0 : (int) number();
                    node.to = node.from;
                    if (take("-")) {
                        node.to = peek("]") ? 65536 : (int) number();
                    }
                    need("]");
                    if (node.from > node.to) {
                        throw error("неверный пропуск в hex-строке");
                    }
                } else {
                    node.negated = take("~");
                    space();
                    if (at + 2 > s.length()) {
                        throw error("незакрытая hex-строка");
                    }
                    final int high = nibble(s.charAt(at));
                    final int low = nibble(s.charAt(at + 1));
                    at += 2;
                    node.mask = (high < 0 ? 0 : 0xf0) | (low < 0 ? 0 : 0x0f);
                    node.value = (Math.max(high, 0) << 4 | Math.max(low, 0)) & node.mask;
                }
                result.add(node);
            }
            return result.toArray(new HexNode[0]);
        }

        int nibble(char c) throws ParseException {
            final int value = Character.digit(c, 16);
            if (value < 0 && c != '?') {
                throw error("неверный символ в hex-строке: " + c);
            }
            return value;
        }

        long number() throws ParseException {
            space();
            final int start = at;
            try {
                if (s.startsWith("0x", at)) {
                    at += 2;
                    while (at < s.length() && Character.digit(s.charAt(at), 16) >= 0) {
                        ++at;
                    }
                    return Long.parseLong(s.substring(start + 2, at), 16);
                }
                while (at < s.length() && Character.isDigit(s.charAt(at))) {
                    ++at;
                }
                final long value = Long.parseLong(s.substring(start, at));
                if (s.startsWith("KB", at)) {
                    at += 2;
                    return value << 10;
                }
                if (s.startsWith("MB", at)) {
                    at += 2;
                    return value << 20;
                }
                return value;
            } catch (NumberFormatException e) {
                throw error("ожидалось число");
            }
        }

        // ---- condition

        Node or() throws ParseException {
            Node left = and();
            while (take("or")) {
                final Node a = left;
                final Node b = and();
                left = scan -> truth(a.eval(scan)) || truth(b.eval(scan));
            }
            return left;
        }

        Node and() throws ParseException {
            Node left = not();
            while (take("and")) {
                final Node a = left;
                final Node b = not();
                left = scan -> truth(a.eval(scan)) && truth(b.eval(scan));
            }
            return left;
        }

        Node not() throws ParseException {
            if (take("not")) {
                final Node a = not();
                return scan -> {
                    final Object value = a.eval(scan);
                    return value == null ? null : (Object) !truth(value);
                };
            }
            if (take("defined")) {
                final Node a = not();
                return scan -> a.eval(scan) != null;
            }
            return comparison();
        }

        Node comparison() throws ParseException {
            final Node a = math(0);
            for (String operator : new String[] { "==", "!=", "<=", ">=", "<", ">" }) {
                if (take(operator)) {
                    final Node b = math(0);
                    return scan -> {
                        final Object x = a.eval(scan);
                        final Object y = b.eval(scan);
                        if (!(x instanceof Long) || !(y instanceof Long)) {
                            return null;
                        }
                        final int c = Long.compare((Long) x, (Long) y);
                        switch (operator) {
                            case "==": return c == 0;
                            case "!=": return c != 0;
                            case "<=": return c <= 0;
                            case ">=": return c >= 0;
                            case "<": return c < 0;
                            default: return c > 0;
                        }
                    };
                }
            }
            return a;
        }

        final String[][] levels = { { "|" }, { "^" }, { "&" }, { "<<", ">>" }, { "+", "-" }, { "*", "\\", "%" } };

        Node math(int level) throws ParseException {
            if (level == levels.length) {
                return unary();
            }
            Node left = math(level + 1);
            while (true) {
                String operator = null;
                for (String candidate : levels[level]) {
                    if (take(candidate)) {
                        operator = candidate;
                        break;
                    }
                }
                if (operator == null) {
                    return left;
                }
                final Node a = left;
                final Node b = math(level + 1);
                final String op = operator;
                left = scan -> {
                    final Object x = a.eval(scan);
                    final Object y = b.eval(scan);
                    if (!(x instanceof Long) || !(y instanceof Long)) {
                        return null;
                    }
                    final long p = (Long) x;
                    final long q = (Long) y;
                    switch (op) {
                        case "|": return p | q;
                        case "^": return p ^ q;
                        case "&": return p & q;
                        case "<<": return q >= 64 || q < 0 ? 0L : p << q;
                        case ">>": return q >= 64 || q < 0 ? 0L : p >> q;
                        case "+": return p + q;
                        case "-": return p - q;
                        case "*": return p * q;
                        case "\\": return q == 0 ? null : (Object) (p / q);
                        default: return q == 0 ? null : (Object) (p % q);
                    }
                };
            }
        }

        Node unary() throws ParseException {
            if (take("-")) {
                final Node a = unary();
                return scan -> a.eval(scan) instanceof Long ? -(Long) a.eval(scan) : null;
            }
            if (take("~")) {
                final Node a = unary();
                return scan -> a.eval(scan) instanceof Long ? ~(Long) a.eval(scan) : null;
            }
            return primary();
        }

        Str string(String id) throws ParseException {
            for (Str str : rule.strings) {
                if (str.id.equals(id)) {
                    return str;
                }
            }
            throw error("нет строки " + id);
        }

        String stringName() {
            final int start = at;
            while (at < s.length() && (Character.isLetterOrDigit(s.charAt(at)) || s.charAt(at) == '_')) {
                ++at;
            }
            return "$" + s.substring(start, at);
        }

        interface Picker {
            Str pick(Scan scan);
        }

        Picker picker() throws ParseException {
            final String name = stringName();
            if (name.equals("$")) {
                if (!insideFor) {
                    throw error("«$» без имени можно только внутри for");
                }
                return scan -> scan.current;
            }
            final Str str = string(name);
            return scan -> str;
        }

        Node[] range() throws ParseException {
            need("(");
            final Node from = math(0);
            need("..");
            final Node to = math(0);
            need(")");
            return new Node[] { from, to };
        }

        static long inRange(Scan scan, Str str, Node[] range) {
            final Object from = range[0].eval(scan);
            final Object to = range[1].eval(scan);
            long count = 0;
            if (from instanceof Long && to instanceof Long) {
                final Found found = scan.of(str);
                for (int i = 0; i < found.count; ++i) {
                    if (found.at[i] >= (Long) from && found.at[i] <= (Long) to) {
                        ++count;
                    }
                }
            }
            return count;
        }

        // them, or ($a, $b*)
        List<Str> set() throws ParseException {
            if (take("them")) {
                if (rule.strings.isEmpty()) {
                    throw error("в правиле нет строк");
                }
                return new ArrayList<>(rule.strings);
            }
            need("(");
            final List<Str> result = new ArrayList<>();
            do {
                need("$");
                final String name = stringName();
                if (s.startsWith("*", at)) {
                    ++at;
                    boolean any = false;
                    for (Str str : rule.strings) {
                        if (str.id.startsWith(name)) {
                            any = true;
                            if (!result.contains(str)) {
                                result.add(str);
                            }
                        }
                    }
                    if (!any) {
                        throw error("нет строк " + name + "*");
                    }
                } else if (!result.contains(string(name))) {
                    result.add(string(name));
                }
            } while (take(","));
            need(")");
            return result;
        }

        // any, all, none or a number (with %) before "of" and "in".
        interface Quantifier {
            boolean enough(Scan scan, int matched, int total);
        }

        Quantifier quantifier() throws ParseException {
            if (take("any")) {
                return (scan, matched, total) -> matched > 0;
            }
            if (take("all")) {
                return (scan, matched, total) -> matched == total;
            }
            if (take("none")) {
                return (scan, matched, total) -> matched == 0;
            }
            return null;
        }

        static Quantifier atLeast(Node count, boolean percent) {
            return (scan, matched, total) -> {
                final Object value = count.eval(scan);
                if (!(value instanceof Long)) {
                    return false;
                }
                final long wanted = percent ? (long) Math.ceil((Long) value * total / 100.0) : (Long) value;
                return wanted == 0 ? matched == 0 : matched >= wanted;
            };
        }

        Node of(Quantifier quantifier) throws ParseException {
            final List<Str> set = set();
            Node[] range = null;
            Node position = null;
            if (take("in")) {
                range = range();
            } else if (take("at")) {
                position = math(0);
            }
            final Node[] within = range;
            final Node exact = position;
            return scan -> {
                int matched = 0;
                for (Str str : set) {
                    if (within != null ? inRange(scan, str, within) > 0
                        : exact != null ? inRange(scan, str, new Node[] { exact, exact }) > 0 : scan.of(str).count > 0) {
                        ++matched;
                    }
                }
                return quantifier.enough(scan, matched, set.size());
            };
        }

        Node loop() throws ParseException {
            Quantifier quantifier = quantifier();
            if (quantifier == null) {
                quantifier = atLeast(math(0), take("%"));
            }
            final Quantifier enough = quantifier;
            if (take("of")) {
                final List<Str> set = set();
                need(":");
                need("(");
                final boolean before = insideFor;
                insideFor = true;
                final Node body = or();
                insideFor = before;
                need(")");
                return scan -> {
                    final Str old = scan.current;
                    int matched = 0;
                    for (Str str : set) {
                        scan.current = str;
                        if (truth(body.eval(scan))) {
                            ++matched;
                        }
                    }
                    scan.current = old;
                    return enough.enough(scan, matched, set.size());
                };
            }
            final String name = word();
            need("in");
            need("(");
            final List<Node> values = new ArrayList<>();
            values.add(math(0));
            Node end = null;
            if (take("..")) {
                end = math(0);
            } else {
                while (take(",")) {
                    values.add(math(0));
                }
            }
            need(")");
            need(":");
            need("(");
            variables.add(name);
            final Node body = or();
            variables.remove(variables.size() - 1);
            need(")");
            final Node last = end;
            return scan -> {
                int matched = 0;
                int total = 0;
                final Long old = scan.variables.get(name);
                if (last != null) {
                    final Object from = values.get(0).eval(scan);
                    final Object to = last.eval(scan);
                    if (!(from instanceof Long) || !(to instanceof Long) || (Long) from > (Long) to) {
                        return false;
                    }
                    for (long i = (Long) from; i <= (Long) to; ++i) {
                        if ((total++ & 1023) == 0) {
                            scan.tick();
                        }
                        scan.variables.put(name, i);
                        if (truth(body.eval(scan))) {
                            ++matched;
                        }
                    }
                } else {
                    for (Node node : values) {
                        ++total;
                        final Object value = node.eval(scan);
                        if (value instanceof Long) {
                            scan.variables.put(name, (Long) value);
                            if (truth(body.eval(scan))) {
                                ++matched;
                            }
                        }
                    }
                }
                scan.variables.put(name, old);
                return enough.enough(scan, matched, total);
            };
        }

        Node primary() throws ParseException {
            space();
            if (take("(")) {
                final Node result = or();
                need(")");
                return result;
            }
            if (take("true")) {
                return scan -> true;
            }
            if (take("false")) {
                return scan -> false;
            }
            if (take("filesize")) {
                return scan -> (long) scan.data.length;
            }
            if (take("for")) {
                return loop();
            }
            final Quantifier quantifier = quantifier();
            if (quantifier != null) {
                need("of");
                return of(quantifier);
            }
            if (take("$")) {
                final Picker picker = picker();
                if (take("at")) {
                    final Node position = math(0);
                    return scan -> inRange(scan, picker.pick(scan), new Node[] { position, position }) > 0;
                }
                if (take("in")) {
                    final Node[] range = range();
                    return scan -> inRange(scan, picker.pick(scan), range) > 0;
                }
                return scan -> scan.of(picker.pick(scan)).count > 0;
            }
            if (take("#")) {
                final Picker picker = picker();
                if (take("in")) {
                    final Node[] range = range();
                    return scan -> inRange(scan, picker.pick(scan), range);
                }
                return scan -> (long) scan.of(picker.pick(scan)).count;
            }
            final boolean offset = peek("@");
            if (offset || peek("!")) {
                ++at;
                final Picker picker = picker();
                Node index = scan -> 1L;
                if (take("[")) {
                    index = math(0);
                    need("]");
                }
                final Node which = index;
                return scan -> {
                    final Object i = which.eval(scan);
                    final Found found = scan.of(picker.pick(scan));
                    if (!(i instanceof Long) || (Long) i < 1 || (Long) i > found.count) {
                        return null;
                    }
                    return (long) (offset ? found.at : found.length)[(int) (long) (Long) i - 1];
                };
            }
            if (at < s.length() && Character.isDigit(s.charAt(at))) {
                final long value = number();
                final Node node = scan -> value;
                final int before = at;
                final boolean percent = take("%");
                if (take("of")) {
                    return of(atLeast(node, percent));
                }
                at = before;
                return node;
            }
            final String name = word();
            final java.util.regex.Matcher m = Pattern.compile("(u?)int(8|16|32)(be)?").matcher(name);
            if (m.matches()) {
                need("(");
                final Node position = math(0);
                need(")");
                final int size = Integer.parseInt(m.group(2)) / 8;
                final boolean unsigned = !m.group(1).isEmpty();
                final boolean big = m.group(3) != null;
                return scan -> {
                    final Object p = position.eval(scan);
                    if (!(p instanceof Long) || (Long) p < 0 || (Long) p + size > scan.data.length) {
                        return null;
                    }
                    long value = 0;
                    for (int i = 0; i < size; ++i) {
                        value |= (scan.data[(int) (long) (Long) p + i] & 255L) << 8 * (big ? size - 1 - i : i);
                    }
                    return unsigned ? value : value << (64 - 8 * size) >> (64 - 8 * size);
                };
            }
            if (variables.contains(name)) {
                return scan -> scan.variables.get(name);
            }
            final Rule other = known.get(name);
            if (other != null) {
                return scan -> Boolean.TRUE.equals(scan.results.get(name));
            }
            throw error("«" + name + "» не поддерживается");
        }
    }

    static Rules compile(String source) {
        final Rules result = new Rules();
        final Map<String, Rule> known = new HashMap<>();
        final Parser parser = new Parser(source, known);
        while (true) {
            int start = parser.at;
            try {
                parser.space();
                start = parser.at;
                if (parser.at >= source.length()) {
                    break;
                }
                if (parser.take("import")) {
                    parser.quoted();
                    continue; // An error is given by the rules using it.
                }
                if (parser.take("include")) {
                    parser.quoted();
                    result.errors.add("include не поддерживается");
                    continue;
                }
                final Rule rule = parser.parseRule();
                if (known.containsKey(rule.name)) {
                    result.errors.add(rule.name + ": повтор имени");
                } else {
                    known.put(rule.name, rule);
                    result.rules.add(rule);
                }
            } catch (ParseException | RuntimeException e) {
                final String name = parser.rule == null || parser.rule.name.isEmpty() ? "?" : parser.rule.name;
                result.errors.add(name + ": " + e.getMessage());
                // Go on with the next rule.
                final Matcher next = Pattern.compile("(?m)^\\s*(?:(?:private|global)\\s+)*rule\\s+\\w+").matcher(source);
                if (!next.find(Math.min(source.length(), Math.max(parser.at, start + 1)))) {
                    break;
                }
                parser.at = next.start();
                parser.variables.clear();
                parser.insideFor = false;
            }
        }
        return result;
    }

    static List<Match> scan(Rules rules, byte[] data, long maxTime) {
        final List<Match> result = new ArrayList<>();
        final Scan scan = new Scan(data, System.currentTimeMillis() + maxTime);
        boolean global = true;
        for (Rule rule : rules.rules) {
            scan.rule = rule;
            final boolean matched = truth(rule.condition.eval(scan));
            scan.results.put(rule.name, matched);
            if (rule.isGlobal && !matched) {
                global = false;
            }
            if (!matched || rule.isPrivate) {
                continue;
            }
            final Match match = new Match();
            match.rule = rule.name;
            match.description = rule.meta.containsKey("description") ? rule.meta.get("description") : "";
            for (Str str : rule.strings) {
                final Found found = scan.found.get(str);
                if (found != null && found.count > 0 && match.strings.size() < 5) {
                    match.strings.add(str.id + " @ 0x" + Integer.toHexString(found.at[0]) + (found.count > 1 ? " ×" + found.count : ""));
                }
            }
            result.add(match);
        }
        return global ? result : new ArrayList<>();
    }
}
