/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.app.Activity;

import org.telegram.messenger.AndroidUtilities;
import org.telegram.messenger.UserConfig;
import org.telegram.tgnet.ConnectionsManager;
import org.telegram.tgnet.TLRPC;
import org.telegram.tgnet.tl.TL_account;
import org.telegram.ui.ActionBar.AlertDialog;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

// Tells at once when somebody signs in to the account. Runs on the UI thread.
public final class SessionGuard {

    private static final long INTERVAL = 30 * 60_000;

    private static final long[] checkedAt = new long[UserConfig.MAX_ACCOUNT_COUNT];
    private static final List<Object[]> waiting = new ArrayList<>(); // account, session

    private SessionGuard() {
    }

    // Sessions not seen before; `known` null means the first check.
    static List<TLRPC.TL_authorization> fresh(List<TLRPC.TL_authorization> sessions, Set<String> known) {
        final List<TLRPC.TL_authorization> result = new ArrayList<>();
        for (TLRPC.TL_authorization session : sessions) {
            if (!session.current && known != null && !known.contains(String.valueOf(session.hash))) {
                result.add(session);
            }
        }
        return result;
    }

    static String describe(TLRPC.TL_authorization session) {
        final StringBuilder text = new StringBuilder();
        if (session.password_pending) {
            text.append("⚠️ Код входа уже введён, осталось ввести облачный пароль!\n");
        }
        return text.append("Устройство: ").append(session.device_model).append(", ").append(session.platform).append(' ').append(session.system_version)
            .append("\nПриложение: ").append(session.app_name).append(' ').append(session.app_version).append(session.official_app ? "" : " (неофициальное)")
            .append("\nМесто: ").append(session.country).append(", IP ").append(session.ip)
            .append("\nВход: ").append(CaseReport.utc(session.date_created * 1000L)).toString();
    }

    static void checkAll(boolean now) {
        if (!SecGramConfig.get(SecGramConfig.SESSION_GUARD)) {
            return;
        }
        for (int account = 0; account < UserConfig.MAX_ACCOUNT_COUNT; ++account) {
            if (UserConfig.getInstance(account).isClientActivated() && (now || System.currentTimeMillis() - checkedAt[account] > INTERVAL)) {
                check(account);
            }
        }
    }

    // From UnconfirmedAuthController: Telegram says there is a new session.
    public static void onNewSession(int account) {
        AndroidUtilities.runOnUIThread(() -> {
            if (SecGramConfig.get(SecGramConfig.SESSION_GUARD)) {
                check(account);
            }
        });
    }

    private static void check(int account) {
        final long previous = checkedAt[account];
        checkedAt[account] = System.currentTimeMillis();
        final long userId = UserConfig.getInstance(account).getClientUserId();
        ConnectionsManager.getInstance(account).sendRequest(new TL_account.getAuthorizations(), (response, error) -> AndroidUtilities.runOnUIThread(() -> {
            if (!(response instanceof TL_account.authorizations)) {
                checkedAt[account] = previous; // Try again at the next chance.
                return;
            }
            if (UserConfig.getInstance(account).getClientUserId() != userId) {
                return; // Another user has signed in meanwhile.
            }
            final List<TLRPC.TL_authorization> sessions = ((TL_account.authorizations) response).authorizations;
            final String key = "known_sessions_" + userId;
            final Set<String> known = SecGramUtils.prefs().getStringSet(key, null);
            final Set<String> now = new HashSet<>();
            for (TLRPC.TL_authorization session : sessions) {
                now.add(String.valueOf(session.hash));
            }
            final List<TLRPC.TL_authorization> fresh = fresh(sessions, known);
            SecGramUtils.prefs().edit().putStringSet(key, now).apply();
            for (TLRPC.TL_authorization session : fresh) {
                Alerts.show("session" + session.hash, "Новый вход в ваш аккаунт!", describe(session), true, account, 0);
                waiting.add(new Object[] { account, session });
            }
            showNext();
        }));
    }

    static void showNext() {
        final Activity activity = SecGramUtils.aliveActivity(null);
        if (waiting.isEmpty() || activity == null || org.telegram.messenger.ApplicationLoader.mainInterfacePaused || org.telegram.messenger.SharedConfig.appLocked) {
            return; // Shown when the app is opened.
        }
        final Object[] first = waiting.remove(0);
        final int account = (int) first[0];
        final TLRPC.TL_authorization session = (TLRPC.TL_authorization) first[1];
        final AlertDialog dialog = new AlertDialog.Builder(activity)
            .setTitle("Новый вход в ваш аккаунт")
            .setMessage(describe(session) + "\n\nЕсли это не вы — завершите сеанс и смените облачный пароль (двухэтапная аутентификация).")
            .setPositiveButton("Это не я: завершить", (d, w) -> terminate(account, session))
            .setNegativeButton("Это я", null)
            .setOnDismissListener(d -> showNext())
            .show();
        dialog.redPositive();
    }

    private static void terminate(int account, TLRPC.TL_authorization session) {
        final TL_account.resetAuthorization request = new TL_account.resetAuthorization();
        request.hash = session.hash;
        ConnectionsManager.getInstance(account).sendRequest(request, (response, error) -> AndroidUtilities.runOnUIThread(() -> {
            final Activity activity = SecGramUtils.aliveActivity(null);
            final String text = response instanceof TLRPC.TL_boolTrue
                ? "Сеанс завершён: " + session.device_model + ".\n\nТеперь смените облачный пароль: Настройки → Конфиденциальность → Двухэтапная аутентификация."
                : error != null && error.text != null && error.text.startsWith("FRESH_RESET_AUTHORISATION_FORBIDDEN")
                    ? "Telegram не разрешает завершать другие сеансы первые 24 часа после входа с этого телефона. Сделайте это с устройства, где вы вошли раньше."
                    : "Сеанс НЕ завершён" + (error == null ? "" : ": " + error.text) + ". Откройте Настройки → Устройства.";
            if (activity != null) {
                SecGramUtils.showText(activity, "Сеанс", text);
            } else {
                SecGramUtils.toast(text);
            }
        }));
    }
}
