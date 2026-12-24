/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.app.Activity;
import android.content.SharedPreferences;

import org.telegram.messenger.ApplicationLoader;
import org.telegram.messenger.FileLog;
import org.telegram.messenger.SharedConfig;
import org.telegram.ui.ActionBar.AlertDialog;

import java.io.File;
import java.security.MessageDigest;
import java.security.SecureRandom;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

// A second passcode: Telegram opens as usual, but the work data of SecGram
// is hidden or destroyed.
public final class PanicPin {

    static final int HIDE = 0;
    static final int WIPE = 1;

    private static final int ROUNDS = 60000;

    // Data the user has entered or collected; the switches stay as they are.
    private static final String[] DATA_KEYS = {
        "watchlist", "watch_hits", "ioc_chats", "ghost_chats", "secret_chats", "templates", "report_author", "panic_hash", "panic_salt", "panic_mode", "panic_hidden",
        "domains", "yara_active",
    };

    private PanicPin() {
    }

    static String hash(String pin, byte[] salt) throws Exception {
        final PBEKeySpec spec = new PBEKeySpec(pin.toCharArray(), salt, ROUNDS, 256);
        return EvidenceZip.hex(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1").generateSecret(spec).getEncoded());
    }

    static byte[] unhex(String hex) {
        final byte[] result = new byte[hex.length() / 2];
        for (int i = 0; i < result.length; ++i) {
            result[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
        }
        return result;
    }

    static boolean isSet() {
        return !SecGramUtils.prefs().getString("panic_hash", "").isEmpty();
    }

    // Cases, keys, notes and this feature itself are not shown.
    static boolean hidden() {
        return SecGramUtils.prefs().getBoolean("panic_hidden", false);
    }

    // From PasscodeView, when the usual passcode did not match.
    public static boolean unlock(String entered) {
        try {
            final String expected = SecGramUtils.prefs().getString("panic_hash", "");
            if (expected.isEmpty()) {
                return false;
            }
            final byte[] salt = unhex(SecGramUtils.prefs().getString("panic_salt", ""));
            if (!MessageDigest.isEqual(hash(entered, salt).getBytes("UTF-8"), expected.getBytes("UTF-8"))) {
                return false;
            }
            if (SecGramUtils.prefs().getInt("panic_mode", HIDE) == WIPE) {
                wipe();
            } else {
                SecGramUtils.prefs().edit().putBoolean("panic_hidden", true).commit();
            }
            // Whatever was open under the lock screen.
            WorkDialog.closeAll();
            SecGramPage.closeAll();
            return true;
        } catch (Exception e) {
            FileLog.e(e);
            return false;
        }
    }

    // The real passcode shows everything again.
    public static void onRealUnlock() {
        if (hidden()) {
            SecGramUtils.prefs().edit().remove("panic_hidden").apply();
        }
    }

    static void wipe() {
        Vault.destroy(); // First the key: the rest is useless without it.
        CaseStore.forget();
        ThreatIntel.forget();
        YaraRules.forget();
        FileInspector.forget();
        Monitoring.forget();
        SecGramTools.forgetPeople();
        final SharedPreferences.Editor editor = SecGramUtils.prefs().edit();
        for (String key : DATA_KEYS) {
            editor.remove(key);
        }
        editor.commit();
        SecGramWatcher.resetTerms();
        ThreatData.setDomainListsText("");
        SecGramUtils.deleteShared();
        final File[] files = ApplicationLoader.applicationContext.getExternalFilesDir(null) == null ? null
            : ApplicationLoader.applicationContext.getExternalFilesDir(null).listFiles();
        if (files != null) {
            for (File file : files) {
                final String name = file.getName();
                if (name.startsWith("SecGram_evidence_") || name.equals("custody.log") || name.equals("ioc_feed.csv") || name.equals("secgram-team.json")) {
                    Vault.deleteRecursively(file);
                }
            }
        }
    }

    static void show(Activity activity) {
        if (SharedConfig.passcodeHash.length() == 0) {
            SecGramUtils.showText(activity, "Экстренный PIN", "Сначала включите код-пароль: Настройки → Конфиденциальность → Код-пароль. Экстренный PIN вводится вместо него.");
            return;
        }
        final String about = "Если вас заставляют открыть Telegram, введите экстренный PIN вместо обычного. Чаты откроются как всегда, а рабочие данные SecGram (дела, файлы, заметки, ключи, мониторинг) будут скрыты или уничтожены.\n\nСами чаты Telegram он НЕ скрывает.";
        final AlertDialog.Builder builder = new WorkDialog(activity)
            .setTitle("Экстренный PIN: " + (isSet() ? "включён" : "выключен"))
            .setMessage(about)
            .setPositiveButton(isSet() ? "Изменить" : "Включить", (d, w) -> askPin(activity))
            .setNegativeButton("Закрыть", null);
        if (isSet()) {
            builder.setNeutralButton("Выключить", (d, w) -> {
                SecGramUtils.prefs().edit().remove("panic_hash").remove("panic_salt").remove("panic_mode").apply();
                SecGramUtils.toast("Экстренный PIN выключен");
            });
        }
        builder.show();
    }

    // null if the PIN can be used, otherwise the reason.
    static String problem(String pin, boolean digits) {
        if (digits && !pin.matches("\\d{4}")) {
            return "Нужно 4 цифры, как у вашего код-пароля";
        }
        if (!digits && pin.length() < 4) {
            return "Нужно хотя бы 4 символа";
        }
        return null;
    }

    private static void askPin(Activity activity) {
        final boolean digits = SharedConfig.passcodeType == SharedConfig.PASSCODE_TYPE_PIN;
        SecGramUtils.askText(activity, "Экстренный PIN", digits ? "4 цифры" : "Пароль", "", false, pin -> {
            final String problem = problem(pin, digits) != null ? problem(pin, digits)
                : SharedConfig.checkPasscode(pin) ? "Он должен отличаться от обычного код-пароля" : null;
            if (problem != null) {
                SecGramUtils.toast(problem);
                return;
            }
            CasesUi.choose(activity, "Что сделать с данными SecGram", new String[] { "Скрыть (вернутся после обычного код-пароля)", "Уничтожить без восстановления" }, mode -> {
                if (mode == WIPE) {
                    new WorkDialog(activity)
                        .setTitle("Уничтожать данные?")
                        .setMessage("После ввода экстренного PIN все дела, файлы, заметки, ключи и список мониторинга исчезнут НАВСЕГДА. Восстановить их не сможет никто.")
                        .setPositiveButton("Включить", (d, w) -> save(pin, mode))
                        .setNegativeButton("Отмена", null)
                        .show();
                } else {
                    save(pin, mode);
                }
            });
        });
    }

    static void save(String pin, int mode) {
        try {
            final byte[] salt = new byte[16];
            new SecureRandom().nextBytes(salt);
            SecGramUtils.prefs().edit().putString("panic_salt", EvidenceZip.hex(salt)).putString("panic_hash", hash(pin, salt)).putInt("panic_mode", mode).apply();
            SecGramUtils.toast("Экстренный PIN включён");
        } catch (Exception e) {
            FileLog.e(e);
            SecGramUtils.toast("Не включён: " + e.getMessage());
        }
    }
}
