/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;

import org.telegram.messenger.ApplicationLoader;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

// The user's YARA rules: kept in the vault, used for files from chats.
final class YaraRules {

    private static final int MAX_RULES = 2 * 1024 * 1024;
    private static final long MAX_SCANNED = 32L * 1024 * 1024;
    private static final long MAX_TIME = 15000;

    static final String EXAMPLE = "rule Telegram_Bot_Stealer {\n  meta:\n    description = \"Отправляет данные Telegram-боту\"\n  strings:\n    $api = \"api.telegram.org/bot\" ascii wide\n"
        + "    $token = /\\d{8,10}:[A-Za-z0-9_-]{35}/ ascii wide\n  condition:\n    all of them\n}\n";

    private static String source;
    private static Yara.Rules compiled;

    private YaraRules() {
    }

    private static File file() {
        return new File(Vault.folder(), "yara");
    }

    static synchronized String source() throws Exception {
        if (source == null) {
            source = file().exists() ? new String(Vault.read(file()), "UTF-8") : "";
            compiled = null;
        }
        return source;
    }

    static synchronized Yara.Rules rules() throws Exception {
        source();
        if (compiled == null) {
            compiled = Yara.compile(source);
        }
        return compiled;
    }

    static synchronized void save(String text) throws Exception {
        if (text.length() > MAX_RULES) {
            throw new Exception("правил слишком много (больше 2 МБ)");
        }
        if (text.trim().isEmpty()) {
            if (file().exists() && !file().delete()) {
                throw new Exception("не удалось удалить");
            }
        } else {
            Vault.write(file(), text.getBytes("UTF-8"));
        }
        source = null;
        compiled = null;
        SecGramUtils.prefs().edit().putBoolean("yara_active", !rules().rules.isEmpty()).apply();
    }

    // Known without opening the vault: asked on the UI thread.
    static boolean active() {
        return SecGramUtils.prefs().getBoolean("yara_active", false) && !PanicPin.hidden();
    }

    static synchronized void forget() {
        source = null;
        compiled = null;
    }

    static boolean isRuleFile(String name) {
        final String lower = name.toLowerCase(Locale.ROOT);
        return lower.endsWith(".yar") || lower.endsWith(".yara");
    }

    static String describe(Yara.Match match) {
        return "YARA: " + match.rule + (match.description.isEmpty() ? "" : " — " + match.description)
            + (match.strings.isEmpty() ? "" : " (" + Finding.join(", ", match.strings) + ")");
    }

    // The file as it is and, for archives, every file inside of it.
    static List<Yara.Match> scan(File file) throws Exception {
        final List<Yara.Match> result = new ArrayList<>();
        if (PanicPin.hidden()) {
            return result;
        }
        final Yara.Rules rules = rules();
        if (rules.rules.isEmpty()) {
            return result;
        }
        final long deadline = System.currentTimeMillis() + MAX_TIME;
        if (file.length() <= MAX_SCANNED) {
            result.addAll(Yara.scan(rules, SecGramUtils.readFully(file), MAX_TIME));
        }
        final byte[] head = FileGuard.readHead(file);
        if (head != null && head[0] == 'P' && head[1] == 'K') {
            scanArchive(rules, file, deadline, result);
        } else if (file.length() > MAX_SCANNED) {
            throw new Exception("файл больше 32 МБ, правила не проверены");
        }
        return result;
    }

    static List<Yara.Match> scan(byte[] data) throws Exception {
        return PanicPin.hidden() ? new ArrayList<>() : Yara.scan(rules(), data, MAX_TIME);
    }

    static void scanArchive(Yara.Rules rules, File file, long deadline, List<Yara.Match> result) throws Exception {
        long left = 2 * MAX_SCANNED;
        try (java.util.zip.ZipFile zip = new java.util.zip.ZipFile(file)) {
            final java.util.Enumeration<? extends java.util.zip.ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements() && result.size() < 50) {
                final java.util.zip.ZipEntry entry = entries.nextElement();
                final String name = entry.getName().toLowerCase(Locale.ROOT);
                if (entry.isDirectory() || name.matches(".*\\.(png|jpe?g|webp|gif|ttf|otf|mp3|mp4|ogg|arsc)$")) {
                    continue;
                }
                final byte[] data;
                try (InputStream in = zip.getInputStream(entry)) {
                    data = ApkInspector.read(in, Math.min(MAX_SCANNED, left));
                } catch (java.util.zip.ZipException encrypted) {
                    continue;
                }
                left -= data.length;
                for (Yara.Match match : Yara.scan(rules, data, deadline - System.currentTimeMillis())) {
                    match.description = (match.description.isEmpty() ? "" : match.description + ", ") + "в " + entry.getName();
                    result.add(match);
                }
                if (left <= 0) {
                    throw new Exception("архив большой, правилами проверена только часть");
                }
            }
        } catch (java.util.zip.ZipException notAnArchive) {
            // The raw file has been checked.
        }
    }

    static String merge(String old, String added) {
        return old.trim().isEmpty() ? added : old.trim() + "\n\n" + added;
    }

    static void importFile(Activity activity, File from) {
        SecGramUtils.work().postRunnable(() -> {
            try (InputStream in = new FileInputStream(from)) {
                final String text = new String(ApkInspector.read(in, MAX_RULES), "UTF-8");
                final Yara.Rules added = Yara.compile(text);
                if (added.rules.isEmpty()) {
                    throw new Exception("рабочих правил в файле нет" + (added.errors.isEmpty() ? "" : ": " + added.errors.get(0)));
                }
                save(merge(source(), text));
                SecGramUtils.toast("Правил добавлено: " + added.rules.size() + (added.errors.isEmpty() ? "" : ", пропущено с ошибками: " + added.errors.size()));
            } catch (Throwable e) {
                SecGramUtils.toast("Не добавлено: " + e.getMessage());
            }
        });
    }

    private static String clipboard() {
        final ClipboardManager manager = (ClipboardManager) ApplicationLoader.applicationContext.getSystemService(Context.CLIPBOARD_SERVICE);
        final ClipData data = manager == null ? null : manager.getPrimaryClip();
        final CharSequence text = data == null || data.getItemCount() == 0 ? null : data.getItemAt(0).getText();
        return text == null ? "" : text.toString();
    }

    static void show() {
        SecGramPage.open(new SecGramPage<Yara.Rules>("Правила YARA") {
            String text = "";

            @Override
            Yara.Rules load() throws Exception {
                text = source();
                return rules();
            }

            @Override
            void build(Yara.Rules rules) {
                button("Изменить", rules.rules.isEmpty() ? "нет правил" : String.valueOf(rules.rules.size()), () ->
                    SecGramUtils.askText(activity(), "Правила YARA", "rule Name { … }", text, true, true, value -> change(() -> save(value))));
                button("Вставить из буфера", null, () -> {
                    final String added = clipboard();
                    if (Yara.compile(added).rules.isEmpty()) {
                        SecGramUtils.toast("В буфере нет рабочих правил YARA");
                        return;
                    }
                    change(() -> save(merge(source(), added)));
                });
                if (rules.rules.isEmpty()) {
                    button("Добавить пример", null, () -> change(() -> save(EXAMPLE)));
                }
                info("Правила проверяют файлы из чатов прямо на телефоне: при открытии и в «SecGram: анализ». Файл никуда не отправляется. Архивы и APK проверяются и внутри.\n\n"
                    + "Файл .yar из чата: «SecGram: анализ» → «Ещё…» → «Добавить эти правила YARA».\n\nНе поддерживаются модули (pe, elf, math…), include и base64: такие правила пропускаются, список ниже.");
                if (!rules.errors.isEmpty()) {
                    header("Не работают: " + rules.errors.size());
                    for (int i = 0; i < Math.min(50, rules.errors.size()); ++i) {
                        row("⚠️", rules.errors.get(i), null);
                    }
                }
                if (!rules.rules.isEmpty()) {
                    header("Работают");
                    for (int i = 0; i < Math.min(200, rules.rules.size()); ++i) {
                        final Yara.Rule rule = rules.rules.get(i);
                        final String about = rule.meta.get("description");
                        row(rule.name, about == null ? "строк: " + rule.strings.size() : about, null);
                    }
                }
            }
        });
    }
}
