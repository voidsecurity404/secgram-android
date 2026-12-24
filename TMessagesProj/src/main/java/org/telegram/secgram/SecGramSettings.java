/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.content.Context;
import android.widget.LinearLayout;
import android.widget.ScrollView;

import org.telegram.messenger.AndroidUtilities;
import org.telegram.ui.ActionBar.AlertDialog;
import org.telegram.ui.Cells.HeaderCell;
import org.telegram.ui.Cells.TextCheckCell;
import org.telegram.ui.Cells.TextInfoPrivacyCell;

// "Безопасность SecGram": all switches in one dialog.
public final class SecGramSettings {

    private SecGramSettings() {
    }

    private static final String[][] ROWS = {
        { "#", "Защита аккаунта" },
        { SecGramConfig.LOGIN_CODE_GUARD, "Защита кода входа", "Предупреждать при попытке отправить код входа от Telegram — главный способ угона аккаунтов." },
        { SecGramConfig.CLIPBOARD_GUARD, "Очищать буфер от кода входа", "Скопированный код входа удаляется из буфера обмена через 30 секунд." },
        { SecGramConfig.CONFIRM_REVOKE, "Подтверждать удаление у всех", "Дополнительный вопрос перед удалением сообщений у собеседника." },
        { "#", "Защита" },
        { SecGramConfig.LINK_GUARD, "Проверка ссылок", "Анализ каждой ссылки: поддельные буквы, имитация брендов и банков, IP-адреса, сокращатели, перенаправления, скачивание APK." },
        { SecGramConfig.CONFIRM_ALL_LINKS, "Подтверждать каждую ссылку", "Показывать анализ даже для безопасных на вид ссылок." },
        { SecGramConfig.BLOCK_EXECUTABLES, "Запретить открытие программ", "APK, EXE, скрипты и другие программы из чатов нельзя открыть." },
        { SecGramConfig.NO_RISKY_AUTODOWNLOAD, "Не скачивать опасное автоматически", "Автозагрузка пропускает программы, скрипты, макросы и замаскированные файлы." },
        { SecGramConfig.FILE_GUARD, "Проверка файлов", "Перед открытием: RTLO, двойные расширения, замаскированные APK и программы, анализ разрешений APK (банковские трояны)." },
        { SecGramConfig.WATCHLIST, "Список наблюдения", "Уведомлять, когда во входящих появляется слово, домен, IP или кошелёк из списка (редактируется ниже)." },
        { SecGramConfig.SCAM_DETECTOR, "Детектор мошенничества", "Предупреждать о сообщениях с признаками мошенничества (призы, «бесплатный Premium», блокировка карты, просьба кода)." },
        { "#", "Удалённые и изменённые" },
        { SecGramConfig.KEEP_DELETED, "Оставлять удалённые в чате", "Удалённые собеседником сообщения остаются с пометкой «Удалено» и временем. Видно только вам." },
        { SecGramConfig.KEEP_EDITS, "Показывать прежние версии", "У изменённых сообщений видно, что было до правки." },
        { "#", "Конфиденциальность" },
        { SecGramConfig.STRIP_METADATA, "Удалять метаданные фото и видео", "GPS-координаты, модель камеры и серийные номера удаляются из JPEG, PNG и MP4, отправленных файлом." },
        { SecGramConfig.STRIP_TRACKING, "Удалять трекеры из ссылок", "utm_*, fbclid, gclid и другие параметры слежки." },
        { SecGramConfig.GHOST_READ, "Не отправлять отметку о прочтении", "Отправитель не увидит двойную галочку." },
        { SecGramConfig.GHOST_TYPING, "Скрывать «печатает…»", "Не отправлять статусы набора, записи и загрузки." },
        { SecGramConfig.GHOST_ONLINE, "Всегда оффлайн", "Не сообщать статус «в сети»." },
        { SecGramConfig.GHOST_STORIES, "Незаметный просмотр историй", "Автор истории не узнает о просмотре." },
        { SecGramConfig.GHOST_MEDIA, "Не отмечать голосовые прослушанными", "Собеседник не увидит, что вы прослушали голосовое или видеосообщение." },
        { SecGramConfig.NO_LINK_PREVIEWS, "Отправлять ссылки без превью", "К вашим ссылкам не прикрепляется превью сайта." },
        { SecGramConfig.HIDE_PHONE, "Скрывать свой номер на экране", "Номер в настройках и профиле маскируется — для демонстрации экрана." },
        { "#", "Расследования и удобство" },
        { SecGramConfig.NAME_HISTORY, "История имён", "Запоминать прежние имена и юзернеймы — видно в «SecGram: анализ»." },
        { SecGramConfig.SHOW_SECONDS, "Время с секундами", "Показывать время сообщений с секундами (12:34:56)." },
    };

    private static void showDomains(Context context) {
        final android.widget.EditText field = SecGramUtils.themed(new android.widget.EditText(context));
        field.setText(ThreatData.domainListsText());
        field.setHint("+mycompany.uz\n-evil-phish.top");
        field.setMinLines(5);
        field.setGravity(android.view.Gravity.TOP);
        final LinearLayout box = new LinearLayout(context);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(AndroidUtilities.dp(24), AndroidUtilities.dp(8), AndroidUtilities.dp(24), 0);
        final android.widget.TextView about = SecGramUtils.themed(new android.widget.TextView(context));
        about.setText("По одному домену в строке: «+домен» — доверенный, «-домен» — запрещённый. Поддомены учитываются.");
        box.addView(about);
        box.addView(field);
        new AlertDialog.Builder(context)
            .setTitle("Свои списки доменов")
            .setView(box)
            .setPositiveButton("Сохранить", (d, w) -> ThreatData.setDomainListsText(field.getText().toString()))
            .setNegativeButton("Отмена", null)
            .show();
    }

    private static void showWatchlist(Context context) {
        final android.widget.EditText field = SecGramUtils.themed(new android.widget.EditText(context));
        field.setText(SecGramWatcher.watchlistText());
        field.setHint("mycompany.uz\n10.20.30.40\nre:пароль|parol");
        field.setMinLines(5);
        field.setGravity(android.view.Gravity.TOP);
        final LinearLayout box = new LinearLayout(context);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(AndroidUtilities.dp(24), AndroidUtilities.dp(8), AndroidUtilities.dp(24), 0);
        box.addView(field);
        final android.widget.TextView hits = SecGramUtils.themed(new android.widget.TextView(context));
        final String text = SecGramWatcher.hitsText();
        hits.setText(text.isEmpty() ? "Совпадений пока нет." : "Последние совпадения:\n" + text);
        hits.setTextIsSelectable(true);
        hits.setPadding(0, AndroidUtilities.dp(12), 0, 0);
        box.addView(hits);
        final ScrollView scroll = new ScrollView(context);
        scroll.addView(box);
        new AlertDialog.Builder(context)
            .setTitle("Список наблюдения")
            .setView(scroll)
            .setPositiveButton("Сохранить", (d, w) -> SecGramWatcher.setWatchlistText(field.getText().toString()))
            .setNegativeButton("Отмена", null)
            .show();
    }

    public static void show(Context context) {
        if (context == null) {
            return;
        }
        final LinearLayout layout = new LinearLayout(context);
        layout.setOrientation(LinearLayout.VERTICAL);
        for (String[] row : ROWS) {
            if (row[0].equals("#")) {
                final HeaderCell header = new HeaderCell(context);
                header.setText(row[1]);
                layout.addView(header);
                continue;
            }
            final String key = row[0];
            final TextCheckCell cell = new TextCheckCell(context);
            cell.setTextAndValueAndCheck(row[1], row[2], SecGramConfig.get(key), true, true);
            cell.setOnClickListener(v -> {
                final boolean value = !SecGramConfig.get(key);
                SecGramConfig.set(key, value);
                cell.setChecked(value);
            });
            layout.addView(cell);
        }
        final android.app.Activity activity = context instanceof android.app.Activity ? (android.app.Activity) context : null;
        final String[][] buttons = {
            { "audit", "Аудит безопасности аккаунта" },
            { "templates", "Шаблоны ответов" },
            { "team_export", "Экспорт настроек для команды" },
            { "team_import", "Импорт настроек команды (из буфера)" },
            { "ioc_feed", "Поделиться собранными IOC (CSV)" },
        };
        int insertAt = 0;
        for (String[] button : buttons) {
            final org.telegram.ui.Cells.TextSettingsCell cell = new org.telegram.ui.Cells.TextSettingsCell(context);
            cell.setText(button[1], true);
            cell.setOnClickListener(v -> {
                if (activity == null) {
                    return;
                }
                switch (button[0]) {
                    case "audit": SecGramTools.showSecurityAudit(activity, org.telegram.messenger.UserConfig.selectedAccount); break;
                    case "templates": SecGramTools.showTemplates(activity); break;
                    case "team_export": SecGramTools.exportTeam(activity); break;
                    case "team_import": SecGramTools.importTeamFromClipboard(activity); break;
                    case "ioc_feed": SecGramTools.shareIocFeed(activity); break;
                }
            });
            layout.addView(cell, insertAt++);
        }

        final org.telegram.ui.Cells.TextSettingsCell update = new org.telegram.ui.Cells.TextSettingsCell(context);
        update.setTextAndValue("Проверить обновления", "версия " + SecGramUpdater.currentVersion(), true);
        update.setOnClickListener(v -> {
            if (context instanceof android.app.Activity) {
                SecGramUpdater.check((android.app.Activity) context, true);
            }
        });
        layout.addView(update);

        final org.telegram.ui.Cells.TextSettingsCell feeds = new org.telegram.ui.Cells.TextSettingsCell(context);
        feeds.setTextAndValue("Обновить базы фишинга", ThreatData.feedsInfo(), true);
        feeds.setOnClickListener(v -> {
            feeds.setTextAndValue("Обновить базы фишинга", "загрузка…", true);
            ThreatData.updateFeeds((count, error) -> {
                feeds.setTextAndValue("Обновить базы фишинга", ThreatData.feedsInfo(), true);
                android.widget.Toast.makeText(context, count > 0 ? ("Загружено доменов: " + count) : ("Ошибка: " + error), android.widget.Toast.LENGTH_LONG).show();
            });
        });
        layout.addView(feeds);

        final org.telegram.ui.Cells.TextSettingsCell domains = new org.telegram.ui.Cells.TextSettingsCell(context);
        domains.setText("Свои списки доменов", true);
        domains.setOnClickListener(v -> showDomains(context));
        layout.addView(domains);

        final org.telegram.ui.Cells.TextSettingsCell watch = new org.telegram.ui.Cells.TextSettingsCell(context);
        watch.setText("Редактировать список наблюдения", true);
        watch.setOnClickListener(v -> showWatchlist(context));
        layout.addView(watch);

        final TextInfoPrivacyCell info = new TextInfoPrivacyCell(context);
        info.setText("SecGram для Android — неофициальный клиент Telegram. Остальные функции настольной версии переносятся постепенно.");
        layout.addView(info);

        final ScrollView scroll = new ScrollView(context);
        scroll.addView(layout);
        new AlertDialog.Builder(context)
            .setTitle("Безопасность SecGram")
            .setView(scroll)
            .setPositiveButton("Готово", null)
            .show();
    }
}
