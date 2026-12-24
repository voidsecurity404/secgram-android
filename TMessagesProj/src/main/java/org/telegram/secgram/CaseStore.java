/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import org.json.JSONArray;
import org.json.JSONObject;
import org.telegram.messenger.FileLog;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;

// All cases, in one encrypted file; attachments are encrypted next to it.
// Call it on SecGramUtils.work() only.
final class CaseStore {

    static final long MAX_ATTACHMENT = 200L * 1024 * 1024;

    private static List<Case> cases;

    private CaseStore() {
    }

    private static File file() {
        return new File(Vault.folder(), "cases");
    }

    static String serialize(List<Case> list) throws Exception {
        final JSONArray array = new JSONArray();
        for (Case item : list) {
            array.put(item.toJson());
        }
        return new JSONObject().put("version", 1).put("cases", array).toString();
    }

    static List<Case> parse(String text) throws Exception {
        final List<Case> result = new ArrayList<>();
        final JSONArray array = new JSONObject(text).getJSONArray("cases");
        for (int i = 0; i < array.length(); ++i) {
            result.add(Case.fromJson(array.getJSONObject(i)));
        }
        return result;
    }

    // Throws if the file can't be read, so it is never overwritten by an
    // empty list.
    static synchronized List<Case> all() throws Exception {
        if (cases == null) {
            cases = file().exists() ? parse(new String(Vault.read(file()), "UTF-8")) : new ArrayList<>();
        }
        return cases;
    }

    static synchronized Case find(String id) throws Exception {
        for (Case item : all()) {
            if (item.id.equals(id)) {
                return item;
            }
        }
        return null;
    }

    static synchronized void save() throws Exception {
        try {
            Vault.write(file(), serialize(all()).getBytes("UTF-8"));
        } catch (Exception e) {
            FileLog.e(e);
            cases = null; // Show what is really saved.
            throw e;
        }
    }

    static synchronized Case create(String title) throws Exception {
        final Case item = new Case();
        item.title = title;
        item.created = item.changed = System.currentTimeMillis();
        all().add(0, item);
        save();
        return item;
    }

    static synchronized boolean add(String caseId, Case.Item item) throws Exception {
        final Case target = find(caseId);
        if (target == null) {
            throw new Exception("дело не найдено");
        }
        item.added = System.currentTimeMillis();
        if (!target.add(item)) {
            return false;
        }
        target.changed = item.added;
        save();
        return true;
    }

    static synchronized void remove(String caseId, String itemId) throws Exception {
        final Case target = find(caseId);
        if (target == null) {
            return;
        }
        for (int i = 0; i < target.items.size(); ++i) {
            final Case.Item item = target.items.get(i);
            if (item.id.equals(itemId)) {
                target.items.remove(i);
                target.changed = System.currentTimeMillis();
                save();
                deleteAttachment(item);
                return;
            }
        }
    }

    static synchronized void delete(String caseId) throws Exception {
        final Case target = find(caseId);
        if (target == null) {
            return;
        }
        all().remove(target);
        save();
        for (Case.Item item : target.items) {
            deleteAttachment(item);
        }
    }

    static synchronized void forget() {
        cases = null;
    }

    static File attachment(Case.Item item) {
        return new File(Vault.folder(), item.file);
    }

    private static void deleteAttachment(Case.Item item) {
        if (!item.file.isEmpty()) {
            attachment(item).delete();
        }
    }

    // Encrypted copy of a file; fills in the hash and the names.
    static void attach(Case.Item item, File source, String name) throws Exception {
        if (source.length() > MAX_ATTACHMENT) {
            throw new Exception("файл больше 200 МБ");
        }
        final String[] hashes = SecGramTools.fileHashes(source);
        if (hashes == null) {
            throw new Exception("не удалось прочитать файл");
        }
        item.file = "file_" + item.id;
        item.fileName = name;
        item.sha256 = hashes[0];
        try (InputStream in = new FileInputStream(source)) {
            Vault.write(attachment(item), in, Vault.key());
        }
    }

    static byte[] readAttachment(Case.Item item) throws Exception {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        Vault.copyTo(attachment(item), out);
        return out.toByteArray();
    }
}
