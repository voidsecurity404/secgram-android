/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;

// The report about a case: the same content as text lines and as HTML.
final class CaseReport {

    private CaseReport() {
    }

    static String utc(long millis) {
        if (millis == 0) {
            return "—";
        }
        final SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(new Date(millis)) + " UTC";
    }

    static String escape(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }

    // Addresses in the text must not be opened by an accidental click.
    static String defangText(String text) {
        return text.replaceAll("(?i)\\bhttp(s?)://", "hxxp$1://");
    }

    interface Out {
        void title(String text);
        void section(String text);
        void line(String name, String value);
        void entry(String time, String head, String body);
        void row(String first, String second);
    }

    static void write(Case c, Map<String, List<String>> shared, String author, long now, Out out) {
        out.title(c.title.isEmpty() ? "Дело" : c.title);
        out.line("Статус", Case.STATUS[c.status]);
        out.line("Приоритет", Case.PRIORITY[c.priority]);
        out.line("Создано", utc(c.created));
        out.line("Отчёт", utc(now));
        if (!author.isEmpty()) {
            out.line("Составил", author);
        }
        out.line("Записей", String.valueOf(c.items.size()));

        out.section("Хронология");
        for (Case.Item item : c.timeline()) {
            final StringBuilder head = new StringBuilder(item.typeTitle());
            if (!item.title.isEmpty()) {
                head.append(": ").append(item.title);
            }
            final StringBuilder body = new StringBuilder();
            if (!item.chat.isEmpty()) {
                body.append("Чат: ").append(item.chat).append(" [id ").append(item.chatId).append("], сообщение ").append(item.messageId).append('\n');
            }
            if (!item.sender.isEmpty()) {
                body.append("Отправитель: ").append(item.sender).append(" [id ").append(item.senderId).append("]\n");
            }
            if (!item.fileName.isEmpty()) {
                body.append("Файл: ").append(item.fileName).append("\nSHA-256: ").append(item.sha256).append('\n');
            }
            body.append(item.type.equals("ioc") ? IocExtractor.defang(new IocExtractor.Ioc(item.iocType, item.text)) : defangText(item.text));
            out.entry(utc(item.time != 0 ? item.time : item.added), head.toString(), body.toString().trim());
        }

        final List<IocExtractor.Ioc> iocs = c.indicators();
        if (!iocs.isEmpty()) {
            out.section("Индикаторы (обезврежены)");
            for (IocExtractor.Ioc ioc : iocs) {
                out.row(ioc.type, IocExtractor.defang(ioc));
            }
        }
        if (!shared.isEmpty()) {
            out.section("Связи с другими делами");
            for (Map.Entry<String, List<String>> entry : shared.entrySet()) {
                out.row(entry.getKey(), Finding.join(", ", entry.getValue()));
            }
        }
    }

    static final String STYLE = "<style>body{font:15px/1.5 sans-serif;max-width:900px;margin:24px auto;padding:0 16px;color:#1b1f24}"
        + "h1{font-size:24px}h2{font-size:18px;margin-top:28px;border-bottom:1px solid #d5dae0}"
        + ".e{border-left:3px solid #3d7edb;padding:4px 12px;margin:14px 0}.t{color:#5b6673;font-size:13px}"
        + "pre{white-space:pre-wrap;word-break:break-word;margin:4px 0;font:14px/1.45 monospace}"
        + "td{padding:3px 14px 3px 0;vertical-align:top;word-break:break-word}</style>";

    static String html(Case c, Map<String, List<String>> shared, String author, long now) {
        final StringBuilder b = new StringBuilder("<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>")
            .append(escape(c.title)).append("</title>").append(STYLE).append("</head><body>\n");
        write(c, shared, author, now, new Out() {
            private boolean table;

            private void table(boolean open) {
                if (table != open) {
                    b.append(open ? "<table>\n" : "</table>\n");
                    table = open;
                }
            }

            @Override
            public void title(String text) {
                b.append("<h1>").append(escape(text)).append("</h1>\n");
            }

            @Override
            public void section(String text) {
                table(false);
                b.append("<h2>").append(escape(text)).append("</h2>\n");
            }

            @Override
            public void line(String name, String value) {
                row(name, value);
            }

            @Override
            public void row(String first, String second) {
                table(true);
                b.append("<tr><td>").append(escape(first)).append("</td><td>").append(escape(second)).append("</td></tr>\n");
            }

            @Override
            public void entry(String time, String head, String body) {
                table(false);
                b.append("<div class=\"e\"><div class=\"t\">").append(escape(time)).append("</div><b>").append(escape(head))
                    .append("</b><pre>").append(escape(body)).append("</pre></div>\n");
            }
        });
        if (b.lastIndexOf("<table>") > b.lastIndexOf("</table>")) {
            b.append("</table>\n");
        }
        return b.append("<p class=\"t\">SecGram для Android</p></body></html>\n").toString();
    }
}
