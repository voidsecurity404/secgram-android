/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.app.Activity;
import android.content.Context;
import android.net.Uri;
import android.text.SpannableStringBuilder;
import android.text.TextUtils;

import org.telegram.messenger.AndroidUtilities;
import org.telegram.messenger.Utilities;
import org.telegram.ui.ActionBar.AlertDialog;

import java.util.Locale;

// Shows the link analysis before an external link is opened.
public final class LinkGuard {

    private static final long APPROVAL_TIME = 60000;

    private static boolean bypass;

    // Browser opens some links again after a request to the server
    // (telegra.ph, t.me): the user must not be asked twice.
    private static String approvedUrl;
    private static long approvedAt;

    private LinkGuard() {
    }

    // Returns true if opening was taken over by a warning dialog.
    // `open` receives the url to open (possibly without trackers).
    public static boolean intercept(Context context, Uri uri, Utilities.Callback<Uri> open) {
        if (bypass || context == null || uri == null) {
            return false;
        }
        final String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        final String url = uri.toString();
        final boolean noScheme = scheme.isEmpty() && url.contains(".");
        if (!noScheme && !scheme.equals("http") && !scheme.equals("https") && !scheme.equals("javascript") && !scheme.equals("data")) {
            return false;
        }
        if (url.equals(approvedUrl) && Math.abs(System.currentTimeMillis() - approvedAt) < APPROVAL_TIME) {
            return false;
        }
        final UrlAnalyzer.UrlReport report = UrlAnalyzer.analyze(url);
        switch (ThreatData.listed(report.asciiHost)) {
            case ALLOWED:
                return false;
            case BLOCKED:
                report.add(Finding.Severity.CRITICAL, "Домен " + report.asciiHost + " в вашем чёрном списке.");
                break;
            default:
                break;
        }
        if (SecGramConfig.get(SecGramConfig.SCAM_DETECTOR) && SecGramTools.linkFromStranger()) {
            report.add(Finding.Severity.WARNING, "Ссылка от незнакомца (его нет в ваших контактах). Мошенники начинают переписку именно так.");
        }
        final String feed = ThreatData.feedMatch(report.asciiHost);
        if (feed != null) {
            report.add(Finding.Severity.CRITICAL, "Адрес есть в базе опасных сайтов " + feed + ".");
        }
        final boolean strip = SecGramConfig.get(SecGramConfig.STRIP_TRACKING);
        final Uri target = strip && !report.cleanUrl.equals(url) ? Uri.parse(report.cleanUrl) : uri;
        if (!SecGramConfig.linkGuard()
            || (!SecGramConfig.get(SecGramConfig.CONFIRM_ALL_LINKS)
                && !report.atLeast(Finding.Severity.WARNING))) {
            if (target != uri) {
                openBypassed(open, target);
                return true;
            }
            return false;
        }
        final Activity activity = SecGramUtils.aliveActivity(context);
        if (activity == null) {
            // Nowhere to ask: only really dangerous links are stopped.
            if (!report.atLeast(Finding.Severity.HIGH)) {
                return false;
            }
            SecGramUtils.toast("SecGram: опасная ссылка не открыта\n" + defang(url));
            return true;
        }
        show(activity, report, url, open, target);
        return true;
    }

    private static void openBypassed(Utilities.Callback<Uri> open, Uri target) {
        approvedUrl = target.toString();
        approvedAt = System.currentTimeMillis();
        bypass = true;
        try {
            open.run(target);
        } finally {
            bypass = false;
        }
    }

    public static void show(Context context, UrlAnalyzer.UrlReport report, String url, Utilities.Callback<Uri> open, Uri target) {
        final SpannableStringBuilder text = new SpannableStringBuilder();
        text.append(AndroidUtilities.replaceTags("**" + report.verdict() + "**")).append("\n\n");
        text.append(url).append("\n");
        if (!TextUtils.isEmpty(report.asciiHost)) {
            text.append("\nХост: ").append(report.asciiHost);
            if (!report.host.equals(report.asciiHost)) {
                text.append(" (отображается как ").append(report.host).append(")");
            }
            if (!TextUtils.isEmpty(report.registrableDomain)) {
                text.append("\nДомен: ").append(report.registrableDomain);
            }
            text.append("\n");
        }
        for (Finding finding : report.findings) {
            text.append("\n").append(finding.severity.mark).append(" ")
                .append(finding.severity.title).append(": ").append(finding.text);
        }
        final boolean dangerous = report.atLeast(Finding.Severity.HIGH);
        final AlertDialog.Builder builder = new AlertDialog.Builder(context);
        builder.setTitle("Проверка ссылки");
        builder.setMessage(text);
        if (open != null) {
            builder.setPositiveButton(dangerous ? "Всё равно открыть" : "Открыть", (dialog, which) -> openBypassed(open, target));
        }
        builder.setNegativeButton("Отмена", null);
        builder.setNeutralButton("Ещё…", (dialog, which) -> showMore(context, report, url));
        final AlertDialog dialog = builder.show();
        if (dangerous && open != null) {
            dialog.redPositive();
        }
    }

    private static void showMore(Context context, UrlAnalyzer.UrlReport report, String url) {
        final CharSequence[] items = {
            "Копировать обезвреженной",
            "Домен и сертификат (с вашего IP)",
            "Перенаправления (с вашего IP)",
            "Безопасный просмотр (с вашего IP)",
        };
        new AlertDialog.Builder(context)
            .setTitle("Ссылка")
            .setItems(items, (d, which) -> {
                if (which == 0) {
                    AndroidUtilities.addToClipboard(defang(url));
                } else if (which == 1 && !TextUtils.isEmpty(report.asciiHost)) {
                    NetChecks.checkServer(report.asciiHost, result -> showText(context, "Домен и сертификат", result));
                } else if (which == 2) {
                    NetChecks.expandRedirects(url, result -> showText(context, "Перенаправления", result));
                } else if (which == 3) {
                    SafePage.show(AndroidUtilities.findActivity(context), url);
                }
            })
            .show();
    }

    private static void showText(Context context, String title, String text) {
        new AlertDialog.Builder(context)
            .setTitle(title)
            .setMessage(text)
            .setPositiveButton("Закрыть", null)
            .setNeutralButton("Копировать", (d, w) -> AndroidUtilities.addToClipboard(text))
            .show();
    }

    public static String defang(String url) {
        String result = url.replaceFirst("(?i)^http", "hxxp");
        final int start = result.indexOf("://");
        if (start < 0) {
            return result.replace(".", "[.]");
        }
        int end = result.indexOf('/', start + 3);
        if (end < 0) {
            end = result.length();
        }
        return result.substring(0, start) + "[://]"
            + result.substring(start + 3, end).replace(".", "[.]").replace("@", "[@]")
            + result.substring(end);
    }
}
