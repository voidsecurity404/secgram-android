/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import org.telegram.messenger.AndroidUtilities;
import org.telegram.messenger.UserConfig;
import org.telegram.ui.ActionBar.AlertDialog;
import org.telegram.ui.ActionBar.BaseFragment;
import org.telegram.ui.LaunchActivity;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

// Asks before passwords, keys and card numbers leave the phone.
public final class SecretGuard {

    private static final long APPROVAL_TIME = 60000;
    private static String approvedText;
    private static long approvedAt;

    private static final Object[][] RULES = {
        { "закрытый ключ", Pattern.compile("-----BEGIN (?:[A-Z]+ ){0,2}PRIVATE KEY(?: BLOCK)?-----") },
        { "ключ AWS", Pattern.compile("\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b") },
        { "токен GitHub", Pattern.compile("\\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})") },
        { "токен GitLab", Pattern.compile("\\bglpat-[A-Za-z0-9_-]{20,}") },
        { "токен Slack", Pattern.compile("\\bxox[abeprs]-[A-Za-z0-9-]{10,}") },
        { "ключ Google API", Pattern.compile("\\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])") },
        { "ключ сервиса ИИ", Pattern.compile("\\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}") },
        { "ключ Stripe", Pattern.compile("\\b[sr]k_live_[A-Za-z0-9]{16,}") },
        { "токен бота Telegram", Pattern.compile("(?<!\\d)\\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])") },
        { "токен доступа JWT", Pattern.compile("\\beyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{10,}") },
        { "пароль в адресе", Pattern.compile("(?i)\\b[a-z][a-z0-9+.-]{1,20}://[^\\s:/@]{1,64}:[^\\s/@]{3,128}@[\\w.-]+") },
        { "пароль", Pattern.compile("(?iu)(?<![\\p{L}\\p{N}])(?:password|passwd|pwd|пароль|parol|secret|api[_-]?key)[\"']?\\s*[:=]\\s*[\"']?([^\\s\"',;]{6,})") },
    };
    private static final Pattern CARD = Pattern.compile("(?<![\\d.])\\d(?:[ -]?\\d){14,18}(?![\\d.]*\\d)");
    private static final Pattern SECRET_FILE = Pattern.compile("(?i)(?:^|.*[/\\\\])(?:id_(?:rsa|dsa|ecdsa|ed25519)|\\.env(?:\\..*)?|.*\\.(?:pem|p12|pfx|key|keystore|jks|kdbx|ovpn|ppk))$");

    private SecretGuard() {
    }

    // Names of what was found, with a masked sample.
    static List<String> find(String text) {
        final List<String> result = new ArrayList<>();
        for (Object[] rule : RULES) {
            final Matcher m = ((Pattern) rule[1]).matcher(text);
            if (m.find()) {
                final String value = m.groupCount() > 0 ? m.group(1) : m.group();
                if (rule[0].equals("пароль") && value.matches("(?iu)https?://.*|[*•.x_-]+|\\p{IsCyrillic}+")) {
                    continue; // "пароль: придумайте", a link or a mask.
                }
                result.add(rule[0] + " (" + mask(value) + ")");
            }
        }
        final Matcher m = CARD.matcher(text);
        while (m.find()) {
            final String digits = m.group().replaceAll("\\D", "");
            if (isCard(digits)) {
                result.add("номер карты (" + digits.substring(0, 4) + " •••• " + digits.substring(digits.length() - 4) + ")");
                break;
            }
        }
        return result;
    }

    private static String mask(String value) {
        return value.length() <= 8 ? "••••" : value.substring(0, 4) + "••••";
    }

    static boolean isCard(String digits) {
        if (digits.length() == 16 && (digits.startsWith("8600") || digits.startsWith("9860") || digits.startsWith("5614"))) {
            return true; // Uzcard and Humo.
        }
        if (digits.length() < 15 || digits.length() > 19 || "23456".indexOf(digits.charAt(0)) < 0) {
            return false;
        }
        int sum = 0;
        for (int i = 0; i < digits.length(); ++i) {
            int d = digits.charAt(digits.length() - 1 - i) - '0';
            if (i % 2 == 1) {
                d = d * 2 > 9 ? d * 2 - 9 : d * 2;
            }
            sum += d;
        }
        return sum % 10 == 0;
    }

    static boolean isSecretFile(String name) {
        return name != null && SECRET_FILE.matcher(name).matches();
    }

    // Returns true if sending was stopped; `send` is called again if the
    // user insists.
    public static boolean check(int account, long dialogId, String text, String fileName, Runnable send) {
        if (!SecGramConfig.get(SecGramConfig.SECRET_GUARD) || dialogId == UserConfig.getInstance(account).getClientUserId()) {
            return false;
        }
        final List<String> found = text == null || text.isEmpty() ? new ArrayList<>() : find(text);
        if (isSecretFile(fileName)) {
            found.add("файл с ключами (" + fileName + ")");
        }
        if (found.isEmpty() || SecGramTools.secretsAllowed(dialogId)) {
            return false;
        }
        final String key = text + "\n" + fileName;
        if (key.equals(approvedText) && Math.abs(System.currentTimeMillis() - approvedAt) < APPROVAL_TIME) {
            return false;
        }
        AndroidUtilities.runOnUIThread(() -> warn(account, dialogId, found, key, send));
        return true;
    }

    private static void warn(int account, long dialogId, List<String> found, String key, Runnable send) {
        final BaseFragment fragment = LaunchActivity.getLastFragment();
        final String list = Finding.join("\n", found);
        if (fragment == null || !AndroidUtilities.isSafeToShow(fragment.getParentActivity())) {
            Alerts.show("secret", "Сообщение НЕ отправлено", "В нём " + list.toLowerCase(Locale.ROOT) + ". Откройте чат и отправьте оттуда, если это нужно.", true, account, dialogId);
            return;
        }
        final Runnable approve = () -> {
            approvedText = key;
            approvedAt = System.currentTimeMillis();
            send.run();
        };
        new AlertDialog.Builder(fragment.getParentActivity())
            .setTitle("Секретные данные в сообщении")
            .setMessage("Найдено:\n" + list + "\n\nПолучатель: " + CasesUi.peerName(account, dialogId) + "\nПосле отправки данные останутся на серверах Telegram и у получателя.")
            .setPositiveButton("Не отправлять", null)
            .setNegativeButton("Отправить", (d, w) -> approve.run())
            .setNeutralButton("Не спрашивать в этом чате", (d, w) -> {
                SecGramTools.allowSecrets(dialogId);
                approve.run();
            })
            .show();
    }
}
