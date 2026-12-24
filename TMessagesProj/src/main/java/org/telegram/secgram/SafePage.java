/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.app.Activity;

import org.telegram.messenger.AndroidUtilities;
import org.telegram.ui.ActionBar.AlertDialog;

import java.net.InetAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

// A suspicious page as text: no scripts, pictures, cookies or downloads.
final class SafePage {

    static final class Page {
        String title = "";
        String text = "";
        final List<String> forms = new ArrayList<>();
        final Finding.Report report = new Finding.Report();
    }

    private static final Pattern ATTRIBUTE = Pattern.compile("([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s\"'>]+)))?");

    private SafePage() {
    }

    // Finds tags in linear time: hostile pages must not hang the app.
    static final class Tags {
        private final String html;
        private boolean quotes = true;
        int start;
        int end;
        boolean closing;
        String name;
        String attributes;

        Tags(String html) {
            this.html = html;
        }

        boolean next() {
            while ((start = html.indexOf('<', end)) >= 0) {
                int at = start + 1;
                closing = at < html.length() && html.charAt(at) == '/';
                if (closing) {
                    ++at;
                }
                final int from = at;
                while (at < html.length() && at - from < 20 && (html.charAt(at) >= 'a' && html.charAt(at) <= 'z' || html.charAt(at) >= 'A' && html.charAt(at) <= 'Z' || at > from && html.charAt(at) >= '0' && html.charAt(at) <= '9')) {
                    ++at;
                }
                if (at == from) {
                    end = start + 1;
                    continue;
                }
                int close = quotes ? quoted(at) : html.indexOf('>', at);
                if (close < 0 && quotes) {
                    quotes = false; // A quote is never closed: ignore them.
                    close = html.indexOf('>', at);
                }
                if (close < 0) {
                    return false;
                }
                name = html.substring(from, at).toLowerCase(Locale.ROOT);
                attributes = html.substring(at, close);
                end = close + 1;
                return true;
            }
            return false;
        }

        private int quoted(int at) {
            char quote = 0;
            for (int i = at; i < html.length(); ++i) {
                final char c = html.charAt(i);
                if (quote != 0) {
                    if (c == quote) {
                        quote = 0;
                    }
                } else if (c == '"' || c == '\'') {
                    quote = c;
                } else if (c == '>') {
                    return i;
                }
            }
            return -1;
        }
    }

    // Text of a small piece of HTML, such as a title or a link.
    static String plain(String html) {
        return unescape(html.substring(0, Math.min(2000, html.length())).replaceAll("<[^>]*>", "")).trim();
    }

    static Map<String, String> attributes(String source) {
        final Map<String, String> result = new LinkedHashMap<>();
        final Matcher m = ATTRIBUTE.matcher(source);
        while (m.find()) {
            final String value = m.group(2) != null ? m.group(2) : m.group(3) != null ? m.group(3) : m.group(4) != null ? m.group(4) : "";
            result.put(m.group(1).toLowerCase(Locale.ROOT), unescape(value));
        }
        return result;
    }

    static String unescape(String text) {
        if (text.indexOf('&') < 0) {
            return text;
        }
        final Matcher m = Pattern.compile("&(#x[0-9a-fA-F]{1,6}|#\\d{1,7}|[a-zA-Z]{2,8});").matcher(text);
        final StringBuffer b = new StringBuffer();
        while (m.find()) {
            final String name = m.group(1);
            String value = m.group();
            try {
                if (name.startsWith("#x")) {
                    value = new String(Character.toChars(Integer.parseInt(name.substring(2), 16)));
                } else if (name.startsWith("#")) {
                    value = new String(Character.toChars(Integer.parseInt(name.substring(1))));
                } else {
                    switch (name) {
                        case "amp": value = "&"; break;
                        case "lt": value = "<"; break;
                        case "gt": value = ">"; break;
                        case "quot": value = "\""; break;
                        case "apos": value = "'"; break;
                        case "nbsp": value = " "; break;
                        case "copy": value = "©"; break;
                        case "mdash": value = "—"; break;
                        case "laquo": value = "«"; break;
                        case "raquo": value = "»"; break;
                    }
                }
            } catch (IllegalArgumentException ignore) {
            }
            m.appendReplacement(b, Matcher.quoteReplacement(value));
        }
        m.appendTail(b);
        return b.toString();
    }

    private static String withoutComments(String html) {
        final StringBuilder result = new StringBuilder();
        int at = 0;
        int start;
        while ((start = html.indexOf("<!--", at)) >= 0) {
            result.append(html, at, start).append(' ');
            final int end = html.indexOf("-->", start + 4);
            if (end < 0) {
                return result.toString();
            }
            at = end + 3;
        }
        return result.append(html, at, html.length()).toString();
    }

    // In the encoding the server or the page itself names.
    static String decode(byte[] raw, String contentType) {
        final Matcher m = Pattern.compile("(?i)charset\\s*=\\s*[\"']?([\\w-]+)").matcher(
            contentType + " " + new String(raw, 0, Math.min(raw.length, 2048), StandardCharsets.ISO_8859_1));
        if (m.find()) {
            try {
                return new String(raw, m.group(1));
            } catch (Exception ignore) {
            }
        }
        return new String(raw, StandardCharsets.UTF_8);
    }

    // Cuts <name …>…</name>, returns the contents, each ended by a zero.
    private static String cut(StringBuilder html, String name) {
        final StringBuilder removed = new StringBuilder();
        String lower = html.toString().toLowerCase(Locale.ROOT);
        final StringBuilder rest = new StringBuilder();
        int at = 0;
        while (true) {
            int start = lower.indexOf("<" + name, at);
            while (start >= 0 && start + name.length() + 1 < lower.length() && Character.isLetterOrDigit(lower.charAt(start + name.length() + 1))) {
                start = lower.indexOf("<" + name, start + 1);
            }
            if (start < 0) {
                break;
            }
            final int end = lower.indexOf("</" + name, start);
            rest.append(html, at, start).append(' ');
            final int open = lower.indexOf('>', start);
            if (end < 0 || open < 0) {
                at = html.length();
                break;
            }
            // The opening tag is kept for its attributes.
            rest.append(html, start, Math.min(open, end) + (open <= end ? 1 : 0));
            if (open < end) {
                removed.append(html, open + 1, end).append('\u0000');
            }
            final int close = lower.indexOf('>', end);
            at = close < 0 ? html.length() : close + 1;
        }
        rest.append(html, at, html.length());
        html.setLength(0);
        html.append(rest);
        return removed.toString();
    }

    static Page analyze(String url, String source) {
        final Page page = new Page();
        final StringBuilder html = new StringBuilder(withoutComments(source).replaceFirst("(?i)^\\s*<!doctype[^>]*>", " "));
        final String scripts = cut(html, "script");
        cut(html, "style");
        page.title = plain(cut(html, "title").split("\u0000", 2)[0]).replaceAll("\\s+", " ");
        final String host = UrlAnalyzer.hostOf(url);
        final String site = UrlAnalyzer.registrableDomain(host);
        final StringBuilder text = new StringBuilder();
        final Set<String> outside = new TreeSet<>();
        final Set<String> asked = new TreeSet<>();
        String action = null;
        final List<String> inputs = new ArrayList<>();
        final Tags m = new Tags(html.toString());
        int at = 0;
        while (m.next()) {
            text.append(html, at, m.start);
            at = m.end;
            final String tag = m.name;
            final boolean closing = m.closing;
            if (tag.matches("p|div|br|li|tr|h[1-6]|form|section|button|label|td|title|option")) {
                text.append('\n');
            }
            if (closing) {
                if (tag.equals("form") && action != null) {
                    addForm(page, action, inputs, site);
                    action = null;
                }
                continue;
            }
            final Map<String, String> attributes = attributes(m.attributes);
            final String target = resolve(url, attributes.containsKey("src") ? attributes.get("src") : attributes.get("href"));
            if ((tag.equals("script") || tag.equals("iframe") || tag.equals("img") || tag.equals("link")) && !target.isEmpty()) {
                final String other = UrlAnalyzer.registrableDomain(UrlAnalyzer.hostOf(target));
                if (!other.isEmpty() && !other.equals(site)) {
                    outside.add(other);
                }
            }
            if (tag.equals("form")) {
                if (action != null) {
                    addForm(page, action, inputs, site);
                }
                action = attributes.containsKey("action") && !attributes.get("action").isEmpty() ? resolve(url, attributes.get("action")) : url;
                inputs.clear();
            } else if (tag.equals("input") || tag.equals("select") || tag.equals("textarea")) {
                final String type = attributes.containsKey("type") ? attributes.get("type").toLowerCase(Locale.ROOT) : tag.equals("input") ? "text" : tag;
                if (!type.matches("hidden|submit|button|image|reset|checkbox|radio")) {
                    final String all = (type + " " + attributes.get("name") + " " + attributes.get("placeholder") + " " + attributes.get("autocomplete") + " " + attributes.get("id")).toLowerCase(Locale.ROOT);
                    final String kind = kind(all);
                    if (kind != null) {
                        asked.add(kind);
                    }
                    final String label = attributes.get("placeholder") != null && !attributes.get("placeholder").isEmpty() ? attributes.get("placeholder") : attributes.get("name");
                    inputs.add((label == null ? "" : label + " ") + "[" + (kind == null ? type : kind) + "]");
                    if (action == null) {
                        action = "";
                    }
                }
            } else if (tag.equals("meta") && "refresh".equalsIgnoreCase(attributes.get("http-equiv")) && attributes.get("content") != null && attributes.get("content").toLowerCase(Locale.ROOT).contains("url=")) {
                page.report.add(Finding.Severity.NOTICE, "Страница сама переходит дальше: " + LinkGuard.defang(resolve(url, attributes.get("content").replaceFirst("(?i).*url=", "").replaceAll("^['\"]|['\"]$", ""))));
            }
        }
        text.append(html, Math.min(at, html.length()), html.length());
        if (action != null) {
            addForm(page, action, inputs, site);
        }
        page.text = unescape(text.toString()).replaceAll("[ \\t\\x0B\\f\\r\\u00a0]+", " ").replaceAll(" ?\\n[ \\n]*", "\n").trim();

        if (!asked.isEmpty()) {
            page.report.add(asked.contains("номер карты") || asked.contains("CVV") || asked.contains("код из SMS") ? Finding.Severity.HIGH : Finding.Severity.WARNING,
                "Страница просит: " + Finding.join(", ", asked));
            final String brand = UrlAnalyzer.imitatedBrand(page.title, host);
            if (brand != null) {
                page.report.add(Finding.Severity.CRITICAL, "Страница называет себя «" + brand + "», но адрес ей не принадлежит: " + host.replace(".", "[.]") + ". Похоже на фишинг.");
            }
            if (url.toLowerCase(Locale.ROOT).startsWith("http://")) {
                page.report.add(Finding.Severity.HIGH, "Данные уходят без шифрования (http).");
            }
        }
        if (scripts.matches("(?s).*api\\.telegram\\.org/bot.*")) {
            page.report.add(Finding.Severity.CRITICAL, "Скрипт отправляет введённое Telegram-боту: приём фишинговых наборов.");
        }
        if (scripts.matches("(?s).*(?:eval\\s*\\(\\s*(?:atob|unescape|function\\s*\\(p,a,c,k,e)|document\\.write\\s*\\(\\s*(?:atob|unescape)).*")) {
            page.report.add(Finding.Severity.WARNING, "Код страницы намеренно запутан.");
        }
        if (page.text.length() < 40 && !scripts.isEmpty()) {
            page.report.add(Finding.Severity.NOTICE, "Без скриптов страница почти пустая: содержимое появляется только в браузере.");
        }
        if (!outside.isEmpty()) {
            page.report.add(Finding.Severity.INFO, "Загружает с других сайтов: " + Finding.join(", ", outside).replace(".", "[.]"));
        }
        return page;
    }

    private static String kind(String all) {
        if (all.matches("(?s).*(?:cvv|cvc|csc).*")) {
            return "CVV";
        } else if (all.matches("(?s).*(?:cc-number|card|карт|karta).*")) {
            return "номер карты";
        } else if (all.matches("(?s).*(?:one-time-code|otp|sms|смс|\\bcode\\b|код\\b|\\bkod\\b).*")) {
            return "код из SMS";
        } else if (all.startsWith("password") || all.matches("(?s).*(?:passw|парол|parol).*")) {
            return "пароль";
        } else if (all.startsWith("tel") || all.matches("(?s).*(?:phone|телефон|telefon).*")) {
            return "телефон";
        } else if (all.startsWith("email") || all.contains("mail")) {
            return "почту";
        } else if (all.matches("(?s).*(?:passport|паспорт|pasport|pinfl|пинфл|jshshir).*")) {
            return "паспорт";
        } else if (all.matches("(?s).*(?:seed|mnemonic|private.?key).*")) {
            return "ключ кошелька";
        }
        return null;
    }

    private static void addForm(Page page, String action, List<String> inputs, String site) {
        if (!inputs.isEmpty()) {
            page.forms.add((action.isEmpty() ? "без формы (обработает скрипт)" : "→ " + LinkGuard.defang(action)) + "\n   " + Finding.join(", ", inputs));
            final String other = action.isEmpty() ? "" : UrlAnalyzer.registrableDomain(UrlAnalyzer.hostOf(action));
            if (!other.isEmpty() && !other.equals(site)) {
                page.report.add(Finding.Severity.HIGH, "Введённые данные уходят на другой сайт: " + other.replace(".", "[.]"));
            }
        }
        inputs.clear();
    }

    private static String resolve(String base, String link) {
        if (link == null || link.isEmpty()) {
            return "";
        }
        try {
            return new URL(new URL(base), link.trim()).toString();
        } catch (Exception e) {
            return "";
        }
    }

    // The phone may be inside of a company network: never ask its servers.
    static void checkAddress(String url) throws Exception {
        final String lower = url.toLowerCase(Locale.ROOT);
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
            throw new Exception("открываются только http и https");
        }
        for (InetAddress address : InetAddress.getAllByName(new URL(url).getHost().replaceAll("[\\[\\]]", ""))) {
            if (address.isLoopbackAddress() || address.isSiteLocalAddress() || address.isLinkLocalAddress() || address.isAnyLocalAddress() || address.isMulticastAddress()) {
                throw new Exception("адрес ведёт во внутреннюю сеть: " + address.getHostAddress());
            }
        }
    }

    static String load(String start, Finding.Severity[] max) throws Exception {
        final StringBuilder text = new StringBuilder();
        String url = start;
        for (int hop = 0; ; ++hop) {
            checkAddress(url);
            final Http.Response response = Http.request("GET", url, null, null, "Accept", "text/html,*/*;q=0.5", "Accept-Language", "ru,en;q=0.7");
            if (response.code >= 300 && response.code < 400 && !response.location.isEmpty()) {
                if (hop >= 8) {
                    throw new Exception("слишком много перенаправлений");
                }
                final String next = resolve(url, response.location);
                text.append("↪ ").append(LinkGuard.defang(url)).append('\n');
                url = next;
                continue;
            }
            text.append("Адрес: ").append(LinkGuard.defang(url)).append("\nОтвет: ").append(response.code).append(", ").append(response.contentType).append('\n');
            final String type = response.contentType.toLowerCase(Locale.ROOT);
            if (!type.isEmpty() && !type.contains("html") && !type.startsWith("text/")) {
                max[0] = type.contains("android.package") || type.contains("octet-stream") || type.contains("msdownload") ? Finding.Severity.HIGH : Finding.Severity.NOTICE;
                return text.append('\n').append(max[0].mark).append(" Это не страница, а файл: ").append(response.contentType).append(". Он не сохранён.").toString();
            }
            final Page page = analyze(url, decode(response.raw, response.contentType));
            max[0] = page.report.max();
            text.append("Заголовок: ").append(page.title).append("\n\n").append(page.report.verdict()).append('\n');
            for (Finding finding : page.report.findings) {
                text.append(finding.severity.mark).append(' ').append(finding.text).append('\n');
            }
            if (!page.forms.isEmpty()) {
                text.append("\nФормы:\n").append(Finding.join("\n", page.forms)).append('\n');
            }
            return text.append("\nТекст страницы:\n").append(page.text.length() > 4000 ? page.text.substring(0, 4000) + "…" : page.text).toString();
        }
    }

    static void show(Activity activity, String url) {
        final AlertDialog progress = new AlertDialog(activity, AlertDialog.ALERT_TYPE_SPINNER);
        progress.setCanCancel(true);
        progress.show();
        SecGramUtils.net().postRunnable(() -> {
            final Finding.Severity[] max = { Finding.Severity.INFO };
            String result;
            boolean failed = false;
            try {
                result = load(url, max);
            } catch (Throwable e) {
                result = "Не удалось открыть: " + (e.getMessage() == null ? e.toString() : e.getMessage());
                failed = true;
            }
            final String text = result;
            final boolean error = failed;
            AndroidUtilities.runOnUIThread(() -> {
                try {
                    progress.dismiss();
                } catch (Exception ignore) {
                }
                if (!AndroidUtilities.isSafeToShow(activity)) {
                    return;
                }
                final AlertDialog.Builder builder = new WorkDialog(activity)
                    .setTitle(max[0].mark + " Безопасный просмотр")
                    .setMessage(text)
                    .setPositiveButton("Закрыть", null)
                    .setNegativeButton("Копировать", (d, w) -> AndroidUtilities.addToClipboard(text));
                if (!error && !PanicPin.hidden()) {
                    builder.setNeutralButton("В дело", (d, w) -> ThreatIntel.addToCase(activity, "Страница " + LinkGuard.defang(url), text));
                }
                builder.show();
            });
        });
    }
}
