/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.app.Activity;

import org.json.JSONObject;
import org.telegram.messenger.AndroidUtilities;
import org.telegram.ui.ActionBar.AlertDialog;

import java.nio.charset.StandardCharsets;
import java.util.List;

// Sends indicators to the user's own MISP or TheHive.
final class SocPush {

    private SocPush() {
    }

    static String base(String url) throws Exception {
        if (url.isEmpty()) {
            throw new Exception("не задан адрес сервера");
        }
        return url.replaceAll("/+$", "");
    }

    // Returns a link to the new event.
    static String misp(String url, String key, String title, List<IocExtractor.Ioc> iocs) throws Exception {
        final JSONObject event = new JSONObject(SecGramTools.formatIocs(iocs, "misp"));
        event.getJSONObject("Event").put("info", title);
        final Http.Response response = Http.request("POST", base(url) + "/events/add", event.toString().getBytes(StandardCharsets.UTF_8),
            "application/json", "Authorization", key, "Accept", "application/json");
        if (response.code != 200 && response.code != 201) {
            throw new Exception(Http.error(response.code) + message(response.body));
        }
        final JSONObject created = new JSONObject(response.body).optJSONObject("Event");
        if (created == null || created.optString("id").isEmpty()) {
            throw new Exception("MISP не подтвердил создание события" + message(response.body));
        }
        return base(url) + "/events/view/" + created.optString("id");
    }

    static String theHive(String url, String key, String title, String description, List<IocExtractor.Ioc> iocs) throws Exception {
        final JSONObject alert = new JSONObject(SecGramTools.formatIocs(iocs, "thehive"));
        alert.put("title", title).put("description", description);
        final Http.Response response = Http.request("POST", base(url) + "/api/v1/alert", alert.toString().getBytes(StandardCharsets.UTF_8),
            "application/json", "Authorization", "Bearer " + key, "Accept", "application/json");
        if (response.code != 200 && response.code != 201) {
            throw new Exception(Http.error(response.code) + message(response.body));
        }
        final String id = new JSONObject(response.body).optString("_id");
        if (id.isEmpty()) {
            throw new Exception("TheHive не подтвердил создание алерта" + message(response.body));
        }
        return base(url) + "/alerts/" + id + "/details";
    }

    private static String message(String body) {
        try {
            final JSONObject json = new JSONObject(body);
            final String text = json.optString("message", json.optString("errors"));
            return text.isEmpty() ? "" : ": " + (text.length() > 200 ? text.substring(0, 200) : text);
        } catch (Exception e) {
            return "";
        }
    }

    static void show(Activity activity, String title, List<IocExtractor.Ioc> iocs) {
        CasesUi.choose(activity, "Куда отправить", new String[] { "MISP (новое событие)", "TheHive (новый алерт)" }, which ->
            SecGramUtils.askText(activity, "Название", "Видно на сервере", title, false, name -> send(activity, which == 0, name, iocs)));
    }

    private static void send(Activity activity, boolean misp, String title, List<IocExtractor.Ioc> iocs) {
        SecGramUtils.net().postRunnable(() -> {
            String link = null;
            String error = null;
            boolean noKey = false;
            try {
                final String url = ThreatIntel.key(misp ? ThreatIntel.MISP_URL : ThreatIntel.HIVE_URL);
                final String key = ThreatIntel.key(misp ? ThreatIntel.MISP_KEY : ThreatIntel.HIVE_KEY);
                noKey = url.isEmpty() || key.isEmpty();
                if (noKey) {
                    throw new Exception("сначала укажите адрес и ключ сервера");
                }
                link = misp ? misp(url, key, title, iocs) : theHive(url, key, title, "Отправлено из SecGram для Android", iocs);
            } catch (Throwable e) {
                error = e.getMessage() == null ? e.toString() : e.getMessage();
            }
            final String result = link;
            final String failure = error;
            final boolean settings = noKey;
            AndroidUtilities.runOnUIThread(() -> {
                if (!AndroidUtilities.isSafeToShow(activity)) {
                    return;
                }
                final AlertDialog.Builder builder = new WorkDialog(activity)
                    .setTitle(result != null ? "Отправлено" : "Не отправлено")
                    .setMessage(result != null ? "Индикаторов: " + iocs.size() + "\n" + result : failure)
                    .setPositiveButton("Закрыть", null);
                if (result != null) {
                    builder.setNegativeButton("Копировать ссылку", (d, w) -> AndroidUtilities.addToClipboard(result));
                } else if (settings) {
                    builder.setNegativeButton("Настроить", (d, w) -> ThreatIntel.showKeys());
                }
                builder.show();
            });
        });
    }
}
