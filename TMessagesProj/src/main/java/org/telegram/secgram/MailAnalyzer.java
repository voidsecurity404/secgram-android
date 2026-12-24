/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import java.io.ByteArrayOutputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

// Saved letters (.eml): who really sent it, where the links lead, what is
// attached. Works offline, so SPF, DKIM and DMARC are taken from the
// verdict of the receiving server.
final class MailAnalyzer {

    static final class Part {
        String type = "text/plain";
        String name = "";
        byte[] data = new byte[0];
    }

    static final class Letter {
        final List<String[]> headers = new ArrayList<>();
        final List<Part> parts = new ArrayList<>();
        final Finding.Report report = new Finding.Report();
        String text = "";
        String body = "";

        String header(String name) {
            for (String[] header : headers) {
                if (header[0].equalsIgnoreCase(name)) {
                    return header[1];
                }
            }
            return "";
        }

        List<String> all(String name) {
            final List<String> result = new ArrayList<>();
            for (String[] header : headers) {
                if (header[0].equalsIgnoreCase(name)) {
                    result.add(header[1]);
                }
            }
            return result;
        }
    }

    private static final Pattern ADDRESS = Pattern.compile("[\\w.+=!#$%&'*/?^`{|}~-]+@([\\w-]+(?:\\.[\\w-]+)+)");
    private static final Pattern WORD = Pattern.compile("=\\?([^?\\s]+)\\?([bBqQ])\\?([^?]*)\\?=(\\s+(?==\\?))?");
    private static final Pattern IP = Pattern.compile("\\[(?:IPv6:)?([0-9a-fA-F:.]{7,45})\\]");

    private MailAnalyzer() {
    }

    static boolean looksLikeMail(String name, byte[] head) {
        if (name.toLowerCase(Locale.ROOT).endsWith(".eml")) {
            return true;
        }
        final List<String[]> start = headers(new String(head, 0, Math.min(head.length, 8000), StandardCharsets.ISO_8859_1));
        return !value(start, "From").isEmpty() && (!value(start, "Received").isEmpty() || !value(start, "Message-ID").isEmpty() || !value(start, "MIME-Version").isEmpty());
    }

    private static Charset charset(String name) {
        try {
            return Charset.forName(name.trim().replace("\"", ""));
        } catch (Exception e) {
            return StandardCharsets.UTF_8;
        }
    }

    static byte[] base64(String text) {
        final ByteArrayOutputStream out = new ByteArrayOutputStream(text.length() * 3 / 4);
        int bits = 0;
        int count = 0;
        for (int i = 0; i < text.length(); ++i) {
            final char c = text.charAt(i);
            final int value = c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26 : c >= '0' && c <= '9' ? c - '0' + 52
                : c == '+' || c == '-' ? 62 : c == '/' || c == '_' ? 63 : -1;
            if (c == '=') {
                break;
            }
            if (value < 0) {
                continue;
            }
            bits = bits << 6 | value;
            count += 6;
            if (count >= 8) {
                count -= 8;
                out.write(bits >> count);
            }
        }
        return out.toByteArray();
    }

    static byte[] quotedPrintable(String text, boolean header) {
        final ByteArrayOutputStream out = new ByteArrayOutputStream(text.length());
        for (int i = 0; i < text.length(); ++i) {
            final char c = text.charAt(i);
            if (header && c == '_') {
                out.write(' ');
            } else if (c == '=' && i + 2 < text.length() && Character.digit(text.charAt(i + 1), 16) >= 0 && Character.digit(text.charAt(i + 2), 16) >= 0) {
                out.write(Character.digit(text.charAt(i + 1), 16) << 4 | Character.digit(text.charAt(i + 2), 16));
                i += 2;
            } else if (c == '=' && !header) {
                // A soft line break.
                while (i + 1 < text.length() && (text.charAt(i + 1) == '\r' || text.charAt(i + 1) == ' ')) {
                    ++i;
                }
                if (i + 1 < text.length() && text.charAt(i + 1) == '\n') {
                    ++i;
                }
            } else {
                out.write(c);
            }
        }
        return out.toByteArray();
    }

    static String decodeHeader(String value) {
        // Raw UTF-8 is read as Latin-1 first.
        final Matcher m = WORD.matcher(value);
        final StringBuffer b = new StringBuffer();
        boolean any = false;
        while (m.find()) {
            any = true;
            final byte[] data = m.group(2).equalsIgnoreCase("b") ? base64(m.group(3)) : quotedPrintable(m.group(3), true);
            m.appendReplacement(b, Matcher.quoteReplacement(new String(data, charset(m.group(1).replaceFirst("\\*.*", "")))));
        }
        m.appendTail(b);
        return any ? b.toString() : new String(value.getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8);
    }

    private static int bodyStart(String raw) {
        final Matcher m = Pattern.compile("\\r?\\n\\r?\\n").matcher(raw);
        return m.find() ? m.end() : raw.length();
    }

    private static List<String[]> headers(String raw) {
        final List<String[]> result = new ArrayList<>();
        for (String line : raw.split("\\r?\\n")) {
            if (line.isEmpty()) {
                break;
            }
            if ((line.charAt(0) == ' ' || line.charAt(0) == '\t') && !result.isEmpty()) {
                final String[] last = result.get(result.size() - 1);
                last[1] = last[1] + " " + line.trim();
            } else if (line.indexOf(':') > 0 && result.size() < 1000) {
                result.add(new String[] { line.substring(0, line.indexOf(':')).trim(), line.substring(line.indexOf(':') + 1).trim() });
            }
        }
        return result;
    }

    private static String value(List<String[]> headers, String name) {
        for (String[] header : headers) {
            if (header[0].equalsIgnoreCase(name)) {
                return header[1];
            }
        }
        return "";
    }

    private static String parameter(String header, String name) {
        final Matcher m = Pattern.compile("(?i)[;\\s]" + name + "\\*?(?:\\d\\*?)?\\s*=\\s*(?:\"([^\"]*)\"|([^;\\s]+))").matcher(header);
        if (!m.find()) {
            return "";
        }
        String result = m.group(1) != null ? m.group(1) : m.group(2);
        if (result.matches("(?i)[\\w-]+'[\\w-]*'.*")) { // RFC 2231: utf-8''%D0%B0…
            final Charset charset = charset(result.substring(0, result.indexOf('\'')));
            result = result.substring(result.indexOf('\'', result.indexOf('\'') + 1) + 1);
            return new String(quotedPrintable(result.replace("=", "=3D").replace('%', '='), false), charset);
        }
        return decodeHeader(result);
    }

    private static void parts(String raw, List<Part> out, int depth) {
        if (depth > 8 || out.size() > 200) {
            return;
        }
        final List<String[]> headers = headers(raw);
        final String type = value(headers, "Content-Type");
        final String body = raw.substring(Math.min(raw.length(), raw.startsWith("\n") || raw.startsWith("\r\n") ? raw.indexOf('\n') + 1 : bodyStart(raw)));
        final String boundary = parameter(";" + type, "boundary");
        if (type.toLowerCase(Locale.ROOT).startsWith("multipart/") && !boundary.isEmpty()) {
            final String[] pieces = ("\n" + body).split("\\r?\\n--" + Pattern.quote(boundary));
            for (int i = 1; i < pieces.length; ++i) {
                if (pieces[i].startsWith("--")) {
                    break;
                }
                parts(pieces[i].replaceFirst("^[ \\t]*\\r?\\n", ""), out, depth + 1);
            }
            return;
        }
        final Part part = new Part();
        part.type = type.isEmpty() ? "text/plain" : type;
        part.name = parameter(";" + value(headers, "Content-Disposition"), "filename");
        if (part.name.isEmpty()) {
            part.name = parameter(";" + type, "name");
        }
        final String encoding = value(headers, "Content-Transfer-Encoding").toLowerCase(Locale.ROOT);
        part.data = encoding.contains("base64") ? base64(body) : encoding.contains("quoted") ? quotedPrintable(body, false) : body.getBytes(StandardCharsets.ISO_8859_1);
        out.add(part);
    }

    private static String domain(String address) {
        final Matcher m = ADDRESS.matcher(address);
        String result = "";
        while (m.find()) {
            result = m.group(1).toLowerCase(Locale.ROOT); // The last one is the real address.
        }
        return result;
    }

    static Letter analyze(byte[] data) {
        final Letter letter = new Letter();
        final String raw = new String(data, StandardCharsets.ISO_8859_1).replaceFirst("^\\s+", "");
        letter.headers.addAll(headers(raw));
        parts(raw, letter.parts, 0);
        final Finding.Report report = letter.report;
        final StringBuilder text = new StringBuilder();

        final String from = decodeHeader(letter.header("From"));
        final String fromDomain = domain(from);
        final String fromSite = fromDomain.isEmpty() ? "" : UrlAnalyzer.registrableDomain(fromDomain);
        final String replyTo = decodeHeader(letter.header("Reply-To"));
        final String returnPath = letter.header("Return-Path");
        text.append("От: ").append(from).append("\nКому: ").append(decodeHeader(letter.header("To")))
            .append("\nТема: ").append(decodeHeader(letter.header("Subject"))).append("\nДата: ").append(letter.header("Date")).append('\n');
        if (!replyTo.isEmpty()) {
            text.append("Ответ придёт на: ").append(replyTo).append('\n');
            if (!domain(replyTo).isEmpty() && !UrlAnalyzer.registrableDomain(domain(replyTo)).equals(fromSite)) {
                report.add(Finding.Severity.HIGH, "Ответ уйдёт на другой домен: " + domain(replyTo) + " вместо " + fromDomain);
            }
        }
        if (!returnPath.isEmpty()) {
            text.append("Return-Path: ").append(returnPath).append('\n');
            if (!domain(returnPath).isEmpty() && !UrlAnalyzer.registrableDomain(domain(returnPath)).equals(fromSite)) {
                report.add(Finding.Severity.NOTICE, "Отправлено через другой домен: " + domain(returnPath) + " (бывает у рассылок)");
            }
        }
        if (letter.all("From").size() > 1) {
            report.add(Finding.Severity.HIGH, "Несколько заголовков From: приём подделки отправителя.");
        }
        final String shown = from.replaceFirst("<[^<>]*>\\s*$", "");
        if (!domain(shown).isEmpty() && from.contains("<") && !UrlAnalyzer.registrableDomain(domain(shown)).equals(fromSite)) {
            report.add(Finding.Severity.CRITICAL, "В имени показан чужой адрес (" + domain(shown) + "), а настоящий — " + fromDomain);
        }
        final String brand = fromDomain.isEmpty() ? null : UrlAnalyzer.imitatedBrand(shown, fromDomain);
        if (brand != null) {
            report.add(Finding.Severity.HIGH, "Отправитель называет себя «" + brand + "», но домен " + fromDomain + " ему не принадлежит.");
        }
        if (!fromDomain.isEmpty()) {
            for (Finding finding : UrlAnalyzer.analyze("https://" + fromDomain).findings) {
                if (finding.severity.ordinal() >= Finding.Severity.WARNING.ordinal()) {
                    report.add(finding.severity, "Домен отправителя: " + finding.text);
                }
            }
        }

        // Only the topmost result was written by the receiving server.
        final List<String> results = letter.all("Authentication-Results");
        final String verdict = results.isEmpty() ? letter.header("ARC-Authentication-Results") : results.get(0);
        if (verdict.isEmpty()) {
            text.append("SPF / DKIM / DMARC: результатов в письме нет\n");
            report.add(Finding.Severity.NOTICE, "Нет результатов проверки подлинности: письмо сохранено не с сервера получателя или заголовки удалены.");
        } else {
            for (String check : new String[] { "spf", "dkim", "dmarc" }) {
                final Matcher m = Pattern.compile("(?i)\\b" + check + "\\s*=\\s*(\\w+)").matcher(verdict);
                final String result = m.find() ? m.group(1).toLowerCase(Locale.ROOT) : "нет";
                text.append(check.toUpperCase(Locale.ROOT)).append(": ").append(result).append(result.equals("pass") ? " ✅\n" : " ⚠️\n");
                if (result.equals("fail") || result.equals("softfail") || result.equals("permerror")) {
                    report.add(check.equals("dmarc") || result.equals("fail") ? Finding.Severity.HIGH : Finding.Severity.WARNING,
                        check.toUpperCase(Locale.ROOT) + " не пройден (" + result + "): отправитель может быть подделан.");
                }
            }
            text.append("Проверил сервер: ").append(verdict.replaceFirst(";.*", "").trim()).append('\n');
        }

        final List<String> hops = letter.all("Received");
        if (!hops.isEmpty()) {
            text.append("\nПуть письма (").append(hops.size()).append("), от отправителя:\n");
            for (int i = hops.size() - 1; i >= 0; --i) {
                final Matcher host = Pattern.compile("(?i)^from\\s+(\\S+)").matcher(hops.get(i));
                final Matcher by = Pattern.compile("(?i)\\bby\\s+(\\S+)").matcher(hops.get(i));
                final Matcher ip = IP.matcher(hops.get(i));
                text.append(hops.size() - i).append(". ").append(host.find() ? host.group(1) : "?").append(ip.find() ? " [" + ip.group(1) + "]" : "")
                    .append(" → ").append(by.find() ? by.group(1).replace(";", "") : "?").append('\n');
            }
        }

        final StringBuilder body = new StringBuilder();
        int links = 0;
        boolean attachments = false;
        for (Part part : letter.parts) {
            final String type = part.type.toLowerCase(Locale.ROOT);
            if (part.name.isEmpty() && type.startsWith("text/")) {
                final String content = new String(part.data, charset(parameter(";" + part.type, "charset").isEmpty() ? "utf-8" : parameter(";" + part.type, "charset")));
                if (!type.startsWith("text/html")) {
                    body.append(content).append('\n');
                    continue;
                }
                final String lower = content.toLowerCase(Locale.ROOT);
                final SafePage.Tags m = new SafePage.Tags(content);
                while (links < 200 && m.next()) {
                    if (m.closing || !m.name.equals("a")) {
                        continue;
                    }
                    final String href = SafePage.attributes(m.attributes).get("href");
                    if (href == null || !href.toLowerCase(Locale.ROOT).startsWith("http")) {
                        continue;
                    }
                    ++links;
                    body.append(href).append('\n');
                    final int end = lower.indexOf("</a", m.end);
                    final String label = SafePage.plain(content.substring(m.end, end < 0 ? Math.min(content.length(), m.end + 300) : end));
                    final Matcher visible = Pattern.compile("(?i)^(?:https?://)?((?:[\\w-]+\\.)+[a-z]{2,24})(?:[/?#:]\\S*)?$").matcher(label);
                    if (visible.matches() && !UrlAnalyzer.registrableDomain(visible.group(1)).equals(UrlAnalyzer.registrableDomain(UrlAnalyzer.hostOf(href)))) {
                        report.add(Finding.Severity.CRITICAL, "Ссылка показывает «" + visible.group(1) + "», а ведёт на " + LinkGuard.defang(href));
                    }
                }
                body.append(SafePage.analyze("https://mail.invalid/", content).text).append('\n');
                if (lower.contains("<form") && lower.contains("<input")) {
                    report.add(Finding.Severity.HIGH, "Форма для ввода данных прямо в письме.");
                }
            } else if (!part.name.isEmpty()) {
                if (!attachments) {
                    text.append("\nВложения:\n");
                    attachments = true;
                }
                text.append("📎 ").append(part.name).append(" (").append(part.data.length).append(" байт)\n   SHA-256 ")
                    .append(EvidenceZip.hex(EvidenceZip.sha256().digest(part.data))).append('\n');
                final List<Finding> found = new ArrayList<>(FileGuard.analyzeName(part.name).findings);
                try {
                    found.addAll(ContainerAnalyzer.analyze(part.data).findings);
                } catch (Throwable e) {
                    report.add(Finding.Severity.NOTICE, part.name + ": не удалось проверить содержимое");
                }
                for (Finding finding : found) {
                    report.add(finding.severity, part.name + ": " + finding.text);
                }
            }
        }
        letter.body = body.toString();
        int shownLinks = 0;
        for (IocExtractor.Ioc ioc : IocExtractor.extract(letter.body.substring(0, Math.min(200000, letter.body.length())))) {
            if (ioc.type.equals("url") && shownLinks++ < 30) {
                final UrlAnalyzer.UrlReport url = UrlAnalyzer.analyze(ioc.value);
                if (url.atLeast(Finding.Severity.WARNING)) {
                    report.add(url.max(), "Ссылка " + LinkGuard.defang(ioc.value) + ": " + url.findings.get(0).text);
                }
            }
        }
        letter.text = text.toString();
        return letter;
    }
}
