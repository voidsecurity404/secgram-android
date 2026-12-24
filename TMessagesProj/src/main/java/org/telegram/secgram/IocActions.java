/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.app.Activity;

import org.telegram.SQLite.SQLiteCursor;
import org.telegram.messenger.AndroidUtilities;
import org.telegram.messenger.FileLog;
import org.telegram.messenger.MessagesStorage;
import org.telegram.tgnet.TLRPC;
import org.telegram.ui.ActionBar.AlertDialog;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;

// What can be done with indicators, and where else they were seen.
final class IocActions {

    private static final int MAX_CHATS = 300;
    private static final int MAX_PER_CHAT = 3000;
    private static final int MAX_RESULTS = 200;

    private IocActions() {
    }

    static void show(Activity activity, int account, List<IocExtractor.Ioc> iocs) {
        final List<CharSequence> titles = new ArrayList<>();
        final List<Runnable> actions = new ArrayList<>();
        titles.add("Где ещё встречались (дела и чаты)");
        actions.add(() -> search(activity, account, iocs));
        titles.add("🔎 Проверить: VirusTotal, AbuseIPDB, URLhaus, CVE");
        actions.add(() -> ThreatIntel.show(activity, iocs));
        final List<String> pages = new ArrayList<>();
        for (IocExtractor.Ioc ioc : iocs) {
            if (ioc.type.equals("url") && ioc.value.toLowerCase(Locale.ROOT).startsWith("http")) {
                pages.add(ioc.value);
            }
        }
        if (!pages.isEmpty()) {
            titles.add("Безопасный просмотр страницы");
            actions.add(() -> {
                if (pages.size() == 1) {
                    SafePage.show(activity, pages.get(0));
                    return;
                }
                final String[] names = new String[pages.size()];
                for (int i = 0; i < names.length; ++i) {
                    names[i] = LinkGuard.defang(pages.get(i));
                }
                CasesUi.choose(activity, "Какую страницу?", names, which -> SafePage.show(activity, pages.get(which)));
            });
        }
        titles.add("Отправить в MISP / TheHive");
        actions.add(() -> SocPush.show(activity, "SecGram: " + iocs.size() + " индикаторов", iocs));
        titles.add("Открыть в сервисах: VirusTotal, Shodan…");
        actions.add(() -> SecGramTools.showLookups(activity, iocs));
        titles.add("Экспорт: JSON / CSV / STIX / MISP / TheHive");
        actions.add(() -> SecGramTools.exportIocs(activity, iocs));
        titles.add("Копировать (обезвреженные)");
        actions.add(() -> {
            final List<String> lines = new ArrayList<>();
            for (IocExtractor.Ioc ioc : iocs) {
                lines.add(ioc.type + ": " + IocExtractor.defang(ioc));
            }
            AndroidUtilities.addToClipboard(Finding.join("\n", lines));
        });
        new WorkDialog(activity)
            .setTitle("Индикаторы: " + iocs.size())
            .setItems(titles.toArray(new CharSequence[0]), (d, which) -> actions.get(which).run())
            .setNegativeButton("Закрыть", null)
            .show();
    }

    // Values to look for: a URL is searched by its full address, a domain
    // also inside of other addresses.
    static List<String> needles(List<IocExtractor.Ioc> iocs) {
        final List<String> result = new ArrayList<>();
        for (IocExtractor.Ioc ioc : iocs) {
            final String value = ioc.value.toLowerCase(Locale.ROOT);
            if (value.length() >= 4 && !result.contains(value)) {
                result.add(value);
            }
        }
        return result;
    }

    // The first needle standing in the text as a whole word, or null.
    static String find(String text, List<String> needles) {
        String value = text;
        if (text.indexOf('[') >= 0 || text.indexOf('(') >= 0 || text.indexOf('{') >= 0 || text.contains("hxx") || text.contains("hXX")) {
            value = IocExtractor.refang(text);
        }
        value = value.toLowerCase(Locale.ROOT);
        for (String needle : needles) {
            int at = -1;
            while ((at = value.indexOf(needle, at + 1)) >= 0) {
                final int end = at + needle.length();
                final boolean left = at == 0 || !wordChar(value.charAt(at - 1));
                // "1.2.3.4" is not in "1.2.3.45", "evil.top" not in "evil.top.uz".
                final boolean right = end == value.length() || !wordChar(value.charAt(end))
                    && !(value.charAt(end) == '.' && end + 1 < value.length() && wordChar(value.charAt(end + 1)));
                if (left && right) {
                    return needle;
                }
            }
        }
        return null;
    }

    private static boolean wordChar(char c) {
        return Character.isLetterOrDigit(c) || c == '-' || c == '_';
    }

    private static List<Long> dialogs(int account) throws InterruptedException {
        final List<Long> result = new ArrayList<>();
        final MessagesStorage storage = MessagesStorage.getInstance(account);
        final CountDownLatch latch = new CountDownLatch(1);
        storage.getStorageQueue().postRunnable(() -> {
            SQLiteCursor cursor = null;
            try {
                cursor = storage.getDatabase().queryFinalized("SELECT did FROM dialogs ORDER BY date DESC LIMIT " + MAX_CHATS);
                while (cursor.next()) {
                    result.add(cursor.longValue(0));
                }
            } catch (Exception e) {
                FileLog.e(e);
            } finally {
                if (cursor != null) {
                    cursor.dispose();
                }
                latch.countDown();
            }
        });
        latch.await();
        return result;
    }

    static void search(Activity activity, int account, List<IocExtractor.Ioc> iocs) {
        final List<String> needles = needles(iocs);
        final AtomicBoolean cancelled = new AtomicBoolean();
        final AlertDialog progress = new AlertDialog(activity, AlertDialog.ALERT_TYPE_MESSAGE);
        progress.setTitle("Поиск индикаторов");
        progress.setMessage("Проверяются сообщения на телефоне…");
        progress.setNegativeButton("Остановить", (d, w) -> cancelled.set(true));
        progress.setOnCancelListener(d -> cancelled.set(true));
        progress.show();
        final Thread thread = new Thread(() -> {
            final List<String> results = new ArrayList<>();
            int scanned = 0;
            int chats = 0;
            try {
                final CountDownLatch cases = new CountDownLatch(1);
                SecGramUtils.work().postRunnable(() -> {
                    try {
                        for (Case c : CaseStore.all()) {
                            for (IocExtractor.Ioc ioc : c.indicators()) {
                                if (needles.contains(ioc.value.toLowerCase(Locale.ROOT))) {
                                    results.add("📁 Дело «" + c.title + "»: " + IocExtractor.defang(ioc));
                                }
                            }
                        }
                    } catch (Throwable e) {
                        FileLog.e(e);
                    }
                    cases.countDown();
                });
                cases.await();
                for (long dialogId : dialogs(account)) {
                    ++chats;
                    long before = Long.MAX_VALUE;
                    for (int inChat = 0; inChat < MAX_PER_CHAT && !cancelled.get() && results.size() < MAX_RESULTS; ) {
                        final List<TLRPC.Message> page = SecGramTools.loadPage(account, dialogId, before);
                        if (page.isEmpty()) {
                            break;
                        }
                        inChat += page.size();
                        scanned += page.size();
                        before = page.get(page.size() - 1).id;
                        for (TLRPC.Message message : page) {
                            final String found = message.message == null || message.message.isEmpty() ? null : find(message.message, needles);
                            if (found != null && results.size() < MAX_RESULTS) {
                                results.add("💬 " + CasesUi.peerName(account, dialogId) + "  #" + message.id + "\n" + CaseReport.utc(message.date * 1000L) + " · " + found.replace(".", "[.]"));
                            }
                        }
                    }
                    if (cancelled.get() || results.size() >= MAX_RESULTS) {
                        break;
                    }
                }
            } catch (Throwable e) {
                FileLog.e(e);
            }
            final String summary = "Проверено сообщений: " + scanned + ", чатов: " + chats + ".\n\n"
                + (results.isEmpty() ? "Больше нигде не встречались." : Finding.join("\n\n", results))
                + "\n\nПоиск идёт только по сообщениям, уже загруженным на телефон.";
            AndroidUtilities.runOnUIThread(() -> {
                try {
                    progress.dismiss();
                } catch (Exception ignore) {
                }
                SecGramUtils.showText(activity, "Где встречались", summary);
            });
        }, "secgramIocSearch");
        thread.setDaemon(true);
        thread.start();
    }
}
