/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

// Investigation: messages, files, people, indicators and notes together.
final class Case {

    static final String[] STATUS = { "Открыто", "В работе", "Закрыто" };
    static final String[] PRIORITY = { "Низкий", "Средний", "Высокий", "Критический" };

    static final class Item {
        String id = UUID.randomUUID().toString();
        String type = "note"; // message, file, person, ioc, note, check
        long time; // When it happened, milliseconds.
        long added;
        String title = "";
        String text = "";
        String chat = "";
        long chatId;
        int messageId;
        String sender = "";
        long senderId;
        String file = ""; // Name of the encrypted copy in the vault.
        String fileName = "";
        String sha256 = "";
        String iocType = "";

        JSONObject toJson() throws JSONException {
            return new JSONObject()
                .put("id", id).put("type", type).put("time", time).put("added", added)
                .put("title", title).put("text", text).put("chat", chat).put("chat_id", chatId)
                .put("message_id", messageId).put("sender", sender).put("sender_id", senderId)
                .put("file", file).put("file_name", fileName).put("sha256", sha256).put("ioc_type", iocType);
        }

        static Item fromJson(JSONObject json) {
            final Item item = new Item();
            item.id = json.optString("id", item.id);
            item.type = json.optString("type", "note");
            item.time = json.optLong("time");
            item.added = json.optLong("added");
            item.title = json.optString("title");
            item.text = json.optString("text");
            item.chat = json.optString("chat");
            item.chatId = json.optLong("chat_id");
            item.messageId = json.optInt("message_id");
            item.sender = json.optString("sender");
            item.senderId = json.optLong("sender_id");
            item.file = json.optString("file");
            item.fileName = json.optString("file_name");
            item.sha256 = json.optString("sha256");
            item.iocType = json.optString("ioc_type");
            return item;
        }

        String typeTitle() {
            switch (type) {
                case "message": return "Сообщение";
                case "file": return "Файл";
                case "person": return "Человек";
                case "ioc": return "Индикатор";
                case "check": return "Проверка";
                default: return "Заметка";
            }
        }
    }

    String id = UUID.randomUUID().toString();
    String title = "";
    int status;
    int priority = 1;
    long created;
    long changed;
    final List<Item> items = new ArrayList<>();

    JSONObject toJson() throws JSONException {
        final JSONArray array = new JSONArray();
        for (Item item : items) {
            array.put(item.toJson());
        }
        return new JSONObject().put("id", id).put("title", title).put("status", status).put("priority", priority)
            .put("created", created).put("changed", changed).put("items", array);
    }

    static Case fromJson(JSONObject json) {
        final Case result = new Case();
        result.id = json.optString("id", result.id);
        result.title = json.optString("title");
        result.status = Math.max(0, Math.min(STATUS.length - 1, json.optInt("status")));
        result.priority = Math.max(0, Math.min(PRIORITY.length - 1, json.optInt("priority", 1)));
        result.created = json.optLong("created");
        result.changed = json.optLong("changed");
        final JSONArray array = json.optJSONArray("items");
        for (int i = 0; array != null && i < array.length(); ++i) {
            final JSONObject item = array.optJSONObject(i);
            if (item != null) {
                result.items.add(Item.fromJson(item));
            }
        }
        return result;
    }

    // The same message, person, file or indicator is kept only once.
    boolean add(Item item) {
        for (Item old : items) {
            if (!old.type.equals(item.type)) {
                continue;
            }
            final boolean same;
            switch (item.type) {
                case "message":
                    same = old.chatId == item.chatId && old.messageId == item.messageId;
                    break;
                case "file":
                    same = !item.sha256.isEmpty() && old.sha256.equals(item.sha256);
                    break;
                case "person":
                    same = old.senderId == item.senderId;
                    break;
                case "ioc":
                    same = old.iocType.equals(item.iocType) && old.text.equals(item.text);
                    break;
                default:
                    same = false;
                    break;
            }
            if (same) {
                return false;
            }
        }
        items.add(item);
        return true;
    }

    // Oldest first; undated entries by the time they were added.
    List<Item> timeline() {
        final List<Item> result = new ArrayList<>(items);
        Collections.sort(result, (a, b) -> Long.compare(a.time != 0 ? a.time : a.added, b.time != 0 ? b.time : b.added));
        return result;
    }

    // Added indicators and those found in the saved texts.
    List<IocExtractor.Ioc> indicators() {
        final Map<String, IocExtractor.Ioc> result = new LinkedHashMap<>();
        for (Item item : items) {
            if (item.type.equals("ioc")) {
                result.put(item.iocType + ":" + item.text, new IocExtractor.Ioc(item.iocType, item.text));
            } else if (item.type.equals("message") || item.type.equals("note")) {
                for (IocExtractor.Ioc ioc : IocExtractor.extract(item.text)) {
                    result.put(ioc.type + ":" + ioc.value, ioc);
                }
            }
            if (!item.sha256.isEmpty()) {
                final String hash = item.sha256.toLowerCase(Locale.ROOT);
                result.put("sha256:" + hash, new IocExtractor.Ioc("sha256", hash));
            }
        }
        return new ArrayList<>(result.values());
    }

    // Titles of other cases by indicators they share with this one.
    Map<String, List<String>> sharedWith(List<Case> all) {
        final Map<String, List<String>> result = new LinkedHashMap<>();
        final List<IocExtractor.Ioc> own = indicators();
        for (Case other : all) {
            if (other.id.equals(id)) {
                continue;
            }
            final List<String> values = new ArrayList<>();
            for (IocExtractor.Ioc ioc : other.indicators()) {
                values.add(ioc.type + ":" + ioc.value);
            }
            for (IocExtractor.Ioc ioc : own) {
                if (values.contains(ioc.type + ":" + ioc.value)) {
                    List<String> titles = result.get(ioc.type + ": " + IocExtractor.defang(ioc));
                    if (titles == null) {
                        titles = new ArrayList<>();
                        result.put(ioc.type + ": " + IocExtractor.defang(ioc), titles);
                    }
                    titles.add(other.title);
                }
            }
        }
        return result;
    }
}
