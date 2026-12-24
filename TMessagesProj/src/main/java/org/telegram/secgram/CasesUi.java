/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.app.Activity;

import org.telegram.messenger.AndroidUtilities;
import org.telegram.messenger.FileLoader;
import org.telegram.messenger.MessageObject;
import org.telegram.messenger.MessagesController;
import org.telegram.messenger.UserConfig;
import org.telegram.messenger.UserObject;
import org.telegram.tgnet.TLRPC;
import org.telegram.ui.ActionBar.AlertDialog;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

// Screens of the cases.
final class CasesUi {

    private CasesUi() {
    }

    // ------------------------------------------------------------- Messages

    static String peerName(int account, long id) {
        final MessagesController controller = MessagesController.getInstance(account);
        if (id > 0) {
            final TLRPC.User user = controller.getUser(id);
            return user == null ? "id " + id : UserObject.getUserName(user) + (user.username == null ? "" : " @" + user.username);
        }
        final TLRPC.Chat chat = controller.getChat(-id);
        return chat == null ? "id " + id : chat.title + (chat.username == null ? "" : " @" + chat.username);
    }

    static Case.Item item(int account, long dialogId, TLRPC.Message message) {
        final Case.Item item = new Case.Item();
        item.type = "message";
        item.time = message.date * 1000L;
        item.text = message.message == null ? "" : message.message;
        item.chatId = dialogId;
        item.chat = peerName(account, dialogId);
        item.messageId = message.id;
        item.senderId = MessageObject.getFromChatId(message);
        item.sender = item.senderId == 0 ? "" : peerName(account, item.senderId);
        return item;
    }

    static void addMessage(Activity activity, int account, MessageObject object) {
        final Case.Item item = item(account, object.getDialogId(), object.messageOwner);
        final String fileName = object.getDocument() != null ? object.getDocumentName() : object.isPhoto() ? "photo_" + item.messageId + ".jpg" : "media_" + item.messageId;
        pick(activity, target -> {
            final File media = FileLoader.getInstance(account).getPathToMessage(object.messageOwner);
            final boolean hasMedia = object.getDocument() != null || object.isPhoto();
            if (hasMedia && media != null && media.isFile()) {
                CaseStore.attach(item, media, fileName);
            }
            final boolean added = CaseStore.add(target.id, item);
            if (!added && !item.file.isEmpty()) {
                CaseStore.attachment(item).delete();
            }
            return !added ? "Уже есть в деле «" + target.title + "»"
                : "Добавлено в дело «" + target.title + "»" + (hasMedia && item.file.isEmpty() ? ". Файл не скачан — сохранён только текст." : "");
        });
    }

    static void addPerson(Activity activity, int account, long userId, String details) {
        final Case.Item item = new Case.Item();
        item.type = "person";
        item.senderId = userId;
        item.sender = peerName(account, userId);
        item.title = item.sender;
        item.text = details;
        addItem(activity, item);
    }

    static void addItem(Activity activity, Case.Item item) {
        pick(activity, target -> CaseStore.add(target.id, item)
            ? "Добавлено в дело «" + target.title + "»"
            : "Уже есть в деле «" + target.title + "»");
    }

    interface Picked {
        String run(Case target) throws Exception; // Returns what to tell the user.
    }

    // Asks for a case; `action` runs in the background.
    static void pick(Activity activity, Picked action) {
        SecGramUtils.work().postRunnable(() -> {
            final List<String> ids = new ArrayList<>();
            final List<CharSequence> titles = new ArrayList<>();
            titles.add("➕ Новое дело");
            try {
                for (Case item : CaseStore.all()) {
                    if (item.status != 2) {
                        ids.add(item.id);
                        titles.add(item.title);
                    }
                }
            } catch (Throwable e) {
                SecGramUtils.toast("Хранилище недоступно: " + e.getMessage());
                return;
            }
            AndroidUtilities.runOnUIThread(() -> {
                if (!AndroidUtilities.isSafeToShow(activity)) {
                    return;
                }
                new WorkDialog(activity)
                    .setTitle("Добавить в дело")
                    .setItems(titles.toArray(new CharSequence[0]), (d, which) -> {
                        if (which == 0) {
                            SecGramUtils.askText(activity, "Новое дело", "Название", "", false, title -> apply(action, null, title));
                        } else {
                            apply(action, ids.get(which - 1), null);
                        }
                    })
                    .setNegativeButton("Отмена", null)
                    .show();
            });
        });
    }

    private static void apply(Picked action, String id, String newTitle) {
        SecGramUtils.work().postRunnable(() -> {
            try {
                final Case target = id != null ? CaseStore.find(id) : CaseStore.create(newTitle);
                if (target == null) {
                    throw new Exception("дело удалено");
                }
                SecGramUtils.toast(action.run(target));
            } catch (Throwable e) {
                SecGramUtils.toast("Не добавлено: " + e.getMessage());
            }
        });
    }

    // ----------------------------------------------------------------- List

    static void showList() {
        SecGramPage.open(new SecGramPage<List<Case>>("Дела") {
            @Override
            List<Case> load() throws Exception {
                return new ArrayList<>(CaseStore.all());
            }

            @Override
            void build(List<Case> list) {
                button("➕ Новое дело", null, () -> SecGramUtils.askText(activity(), "Новое дело", "Название", "", false,
                    title -> change(() -> CaseStore.create(title))));
                for (int status = 0; status < Case.STATUS.length; ++status) {
                    boolean first = true;
                    for (Case item : list) {
                        if (item.status != status) {
                            continue;
                        }
                        if (first) {
                            header(Case.STATUS[status]);
                            first = false;
                        }
                        row(item.title, Case.PRIORITY[item.priority] + " приоритет · записей: " + item.items.size() + "\nИзменено " + CaseReport.utc(item.changed),
                            () -> showCase(item.id, item.title));
                    }
                }
                info(list.isEmpty()
                    ? "Дело собирает сообщения, файлы, людей и индикаторы вместе. Добавляйте их через «SecGram: анализ» → «Ещё…»."
                    : "Дела и файлы зашифрованы (AES-256) ключом, который не покидает этот телефон. В резервную копию они не попадают: важное выгружайте отчётом.");
            }
        });
    }

    private static final class View {
        Case target;
        Map<String, List<String>> shared;
    }

    static void showCase(String id, String title) {
        SecGramPage.open(new SecGramPage<View>(title) {
            private int limit = 200;

            @Override
            View load() throws Exception {
                final View view = new View();
                view.target = CaseStore.find(id);
                if (view.target != null) {
                    view.target = Case.fromJson(view.target.toJson()); // Own copy for the UI thread.
                    view.shared = view.target.sharedWith(CaseStore.all());
                }
                return view;
            }

            @Override
            void build(View view) {
                final Case c = view.target;
                if (c == null) {
                    info("Дело удалено.");
                    return;
                }
                actionBar.setTitle(c.title);
                button("Статус", Case.STATUS[c.status], () -> choose(activity(), "Статус", Case.STATUS, which -> change(() -> {
                    CaseStore.find(id).status = which;
                    CaseStore.save();
                })));
                button("Приоритет", Case.PRIORITY[c.priority], () -> choose(activity(), "Приоритет", Case.PRIORITY, which -> change(() -> {
                    CaseStore.find(id).priority = which;
                    CaseStore.save();
                })));
                button("Добавить заметку", null, () -> SecGramUtils.askText(activity(), "Заметка", "Что выяснилось", "", true, text -> change(() -> {
                    final Case.Item note = new Case.Item();
                    note.time = System.currentTimeMillis();
                    note.text = text;
                    CaseStore.add(id, note);
                })));
                button("Отчёт", "PDF, HTML, ZIP", () -> chooseReport(activity(), id));
                final List<IocExtractor.Ioc> iocs = c.indicators();
                if (!iocs.isEmpty()) {
                    button("Индикаторы", String.valueOf(iocs.size()), () -> IocActions.show(activity(), UserConfig.selectedAccount, iocs));
                }
                if (!view.shared.isEmpty()) {
                    header("Те же индикаторы в других делах");
                    for (Map.Entry<String, List<String>> entry : view.shared.entrySet()) {
                        row(entry.getKey(), Finding.join(", ", entry.getValue()), null);
                    }
                }
                header("Хронология");
                final List<Case.Item> timeline = c.timeline();
                String day = "";
                for (int i = 0; i < Math.min(limit, timeline.size()); ++i) {
                    final Case.Item item = timeline.get(i);
                    final String time = CaseReport.utc(item.time != 0 ? item.time : item.added);
                    if (!time.substring(0, 10).equals(day)) {
                        day = time.substring(0, 10);
                        header(day);
                    }
                    final String text = item.text.length() > 300 ? item.text.substring(0, 300) + "…" : item.text;
                    row(time.substring(11, 19) + "  " + item.typeTitle() + (item.sender.isEmpty() ? "" : ": " + item.sender),
                        (item.fileName.isEmpty() ? "" : "📎 " + item.fileName + "\n") + text, () -> showItem(activity(), id, item, this::change));
                }
                if (timeline.size() > limit) {
                    button("Показать ещё", String.valueOf(timeline.size() - limit), () -> {
                        limit += 200;
                        reload();
                    });
                }
                info(timeline.isEmpty() ? "Пока пусто. Нажмите на сообщение → «SecGram: анализ» → «Ещё…» → «Добавить в дело»." : "Время указано в UTC.");
                button("Переименовать", null, () -> SecGramUtils.askText(activity(), "Название", "", c.title, false, text -> change(() -> {
                    CaseStore.find(id).title = text;
                    CaseStore.save();
                })));
                button("Удалить дело", null, () -> new WorkDialog(activity())
                    .setTitle("Удалить дело?")
                    .setMessage("«" + c.title + "» и все его файлы (" + c.items.size() + " записей) будут удалены безвозвратно.")
                    .setPositiveButton("Удалить", (d, w) -> SecGramUtils.work().postRunnable(() -> {
                        try {
                            CaseStore.delete(id);
                            AndroidUtilities.runOnUIThread(this::finishFragment);
                        } catch (Throwable e) {
                            SecGramUtils.toast("Не удалено: " + e.getMessage());
                        }
                    }))
                    .setNegativeButton("Отмена", null)
                    .show());
            }
        });
    }

    private interface Changer {
        void change(SecGramPage.Action action);
    }

    interface Chosen {
        void run(int which);
    }

    static void choose(Activity activity, String title, String[] values, Chosen done) {
        new WorkDialog(activity)
            .setTitle(title)
            .setItems(values, (d, which) -> done.run(which))
            .setNegativeButton("Отмена", null)
            .show();
    }

    private static void showItem(Activity activity, String caseId, Case.Item item, Changer changer) {
        final StringBuilder text = new StringBuilder(CaseReport.utc(item.time != 0 ? item.time : item.added)).append('\n');
        if (!item.chat.isEmpty()) {
            text.append("Чат: ").append(item.chat).append(" [id ").append(item.chatId).append("], сообщение ").append(item.messageId).append('\n');
        }
        if (!item.sender.isEmpty()) {
            text.append("Отправитель: ").append(item.sender).append(" [id ").append(item.senderId).append("]\n");
        }
        if (!item.file.isEmpty()) {
            text.append("Файл: ").append(item.fileName).append("\nSHA-256: ").append(item.sha256).append('\n');
        }
        text.append('\n').append(CaseReport.defangText(item.text));
        final AlertDialog.Builder builder = new WorkDialog(activity)
            .setTitle(item.typeTitle())
            .setMessage(text)
            .setPositiveButton("Копировать", (d, w) -> AndroidUtilities.addToClipboard(text))
            .setNegativeButton("Убрать из дела", (d, w) -> new WorkDialog(activity)
                .setTitle("Убрать запись?")
                .setMessage(item.file.isEmpty() ? "Запись будет удалена из дела." : "Запись и сохранённая копия файла будут удалены.")
                .setPositiveButton("Убрать", (d2, w2) -> changer.change(() -> CaseStore.remove(caseId, item.id)))
                .setNegativeButton("Отмена", null)
                .show());
        if (!item.file.isEmpty()) {
            // Zipped, so a harmful file is not opened by accident.
            builder.setNeutralButton("Файл (ZIP)", (d, w) -> SecGramUtils.export(activity, "secgram_file_" + item.messageId + ".zip", "application/zip", out -> {
                final EvidenceZip zip = new EvidenceZip(out);
                zip.add("files/" + EvidenceZip.safeName(item.fileName), CaseStore.readAttachment(item));
                zip.finish();
            }));
        }
        builder.show();
    }

    // --------------------------------------------------------------- Report

    private static void chooseReport(Activity activity, String id) {
        choose(activity, "Отчёт", new String[] { "PDF", "HTML", "ZIP: отчёт, файлы и индикаторы с SHA-256" }, which -> SecGramUtils.askText(activity, "Кто составил", "Имя или отдел (можно оставить пустым)", SecGramUtils.prefs().getString("report_author", ""), false, true, author -> {
            SecGramUtils.prefs().edit().putString("report_author", author).apply();
            final String[] names = { "report.pdf", "report.html", "case.zip" };
            final String[] types = { "application/pdf", "text/html", "application/zip" };
            SecGramUtils.export(activity, "SecGram_" + names[which], types[which], out -> writeReport(CaseStore.find(id), which, author, out));
        }));
    }

    static void writeReport(Case c, int format, String author, OutputStream out) throws Exception {
        if (c == null) {
            throw new Exception("дело удалено");
        }
        final long now = System.currentTimeMillis();
        final Map<String, List<String>> shared = c.sharedWith(CaseStore.all());
        if (format == 0) {
            PdfReport.write(c, shared, author, now, out);
            return;
        }
        final byte[] html = CaseReport.html(c, shared, author, now).getBytes("UTF-8");
        if (format == 1) {
            out.write(html);
            return;
        }
        final EvidenceZip zip = new EvidenceZip(out);
        zip.add("report.html", html);
        zip.add("case.json", c.toJson().toString(2).getBytes("UTF-8"));
        final List<IocExtractor.Ioc> iocs = c.indicators();
        if (!iocs.isEmpty()) {
            zip.add("iocs.csv", SecGramTools.formatIocs(iocs, "csv").getBytes("UTF-8"));
            zip.add("iocs.stix.json", SecGramTools.formatIocs(iocs, "stix").getBytes("UTF-8"));
        }
        for (Case.Item item : c.items) {
            if (!item.file.isEmpty()) {
                zip.add("files/" + EvidenceZip.safeName(item.fileName), new ByteArrayInputStream(CaseStore.readAttachment(item)));
            }
        }
        zip.finish();
    }
}
