/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import org.json.JSONArray;
import org.json.JSONObject;
import org.telegram.messenger.FileLog;
import org.telegram.ui.ActionBar.AlertDialog;
import org.telegram.messenger.AndroidUtilities;
import org.telegram.messenger.UserConfig;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

// "Мониторинг": what the watchlist has found.
final class Monitoring {

    private static final int MAX = 500;

    private static List<JSONObject> hits;

    private Monitoring() {
    }

    private static File file() {
        return new File(Vault.folder(), "hits");
    }

    private static List<JSONObject> all() throws Exception {
        if (hits == null) {
            final List<JSONObject> result = new ArrayList<>();
            if (file().exists()) {
                final JSONArray array = new JSONArray(new String(Vault.read(file()), "UTF-8"));
                for (int i = 0; i < array.length(); ++i) {
                    result.add(array.getJSONObject(i));
                }
            }
            hits = result;
        }
        return hits;
    }

    static synchronized List<JSONObject> list() throws Exception {
        return new ArrayList<>(all());
    }

    static synchronized void add(String term, String found, boolean important, long dialogId, String chat, int messageId, int date, String text) {
        try {
            final List<JSONObject> list = all();
            list.add(0, new JSONObject().put("term", term).put("found", found).put("important", important)
                .put("chat_id", dialogId).put("chat", chat).put("message_id", messageId).put("date", date)
                .put("text", text.length() > 1000 ? text.substring(0, 1000) : text));
            while (list.size() > MAX) {
                list.remove(list.size() - 1);
            }
            save();
        } catch (Exception e) {
            FileLog.e(e);
        }
    }

    private static void save() throws Exception {
        final JSONArray array = new JSONArray();
        for (JSONObject hit : hits) {
            array.put(hit);
        }
        Vault.write(file(), array.toString().getBytes("UTF-8"));
    }

    static synchronized void clear() throws Exception {
        hits = new ArrayList<>();
        save();
    }

    static synchronized void forget() {
        hits = null;
    }

    static final String HELP = "По одному в строке:\n"
        + "слово или домен — искать в тексте\n"
        + "re:пароль|parol — регулярное выражение\n"
        + "brand:mycompany.uz — домены-подделки под ваш\n"
        + "! в начале — важное: уведомление со звуком";

    static void show() {
        SecGramPage.open(new SecGramPage<List<JSONObject>>("Мониторинг") {
            @Override
            List<JSONObject> load() throws Exception {
                return list();
            }

            @Override
            void build(List<JSONObject> list) {
                button("Что искать", String.valueOf(WatchTerms.parse(SecGramWatcher.watchlistText()).size()), () ->
                    SecGramUtils.askText(activity(), "Что искать", "mycompany.uz\n!brand:mycompany.uz\nre:пароль|parol", SecGramWatcher.watchlistText(), true, true, text -> {
                        SecGramWatcher.setWatchlistText(text);
                        final List<String> wrong = WatchTerms.wrongLines(text);
                        if (!wrong.isEmpty()) {
                            SecGramUtils.showText(activity(), "Строки с ошибкой", "Не будут работать:\n\n" + Finding.join("\n", wrong));
                        }
                        reload();
                    }));
                info(HELP + "\n\nПроверяются новые сообщения во всех чатах и каналах, пока SecGram работает. Для уведомлений в фоне нужен запущенный SecGram.");
                final String old = SecGramUtils.prefs().getString("watch_hits", "");
                if (!old.isEmpty()) {
                    button("Совпадения из прежних версий", null, () -> SecGramUtils.showText(activity(), "Совпадения", old));
                }
                if (!list.isEmpty()) {
                    header("Найдено");
                }
                for (int i = 0; i < Math.min(200, list.size()); ++i) {
                    final JSONObject hit = list.get(i);
                    row((hit.optBoolean("important") ? "🔴 " : "") + hit.optString("found") + " · " + hit.optString("chat"),
                        CaseReport.utc(hit.optLong("date") * 1000) + "\n" + (hit.optString("text").length() > 200 ? hit.optString("text").substring(0, 200) + "…" : hit.optString("text")),
                        () -> showHit(hit));
                }
                if (!list.isEmpty()) {
                    button("Очистить", null, () -> change(Monitoring::clear));
                } else {
                    info("Совпадений пока нет.");
                }
            }

            private void showHit(JSONObject hit) {
                final String text = hit.optString("chat") + " [id " + hit.optLong("chat_id") + "], сообщение " + hit.optInt("message_id") + "\n"
                    + CaseReport.utc(hit.optLong("date") * 1000) + "\nПравило: " + hit.optString("term") + "\n\n" + CaseReport.defangText(hit.optString("text"));
                final AlertDialog.Builder builder = new WorkDialog(activity())
                    .setTitle(hit.optString("found"))
                    .setMessage(text)
                    .setPositiveButton("В дело", (d, w) -> {
                        final Case.Item item = new Case.Item();
                        item.type = "message";
                        item.time = hit.optLong("date") * 1000;
                        item.chat = hit.optString("chat");
                        item.chatId = hit.optLong("chat_id");
                        item.messageId = hit.optInt("message_id");
                        item.text = hit.optString("text");
                        CasesUi.addItem(activity(), item);
                    })
                    .setNegativeButton("Копировать", (d, w) -> AndroidUtilities.addToClipboard(text));
                final List<IocExtractor.Ioc> iocs = IocExtractor.extract(hit.optString("text"));
                if (!iocs.isEmpty()) {
                    builder.setNeutralButton("Индикаторы", (d, w) -> IocActions.show(activity(), UserConfig.selectedAccount, iocs));
                }
                builder.show();
            }
        });
    }
}
