/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.app.Activity;

import org.json.JSONArray;
import org.json.JSONObject;
import org.telegram.messenger.AndroidUtilities;
import org.telegram.messenger.FileLog;
import org.telegram.ui.ActionBar.AlertDialog;

import java.io.File;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;

// Reputation of indicators from services, with the user's own API keys.
// Asked only when the user presses the button; only the indicator is sent.
final class ThreatIntel {

    static final String VT = "virustotal";
    static final String ABUSEIPDB = "abuseipdb";
    static final String URLHAUS = "abusech";
    static final String MISP_URL = "misp_url";
    static final String MISP_KEY = "misp_key";
    static final String HIVE_URL = "hive_url";
    static final String HIVE_KEY = "hive_key";

    // Changed only by tests.
    static String vtBase = "https://www.virustotal.com/api/v3/";
    static String abuseBase = "https://api.abuseipdb.com/api/v2/";
    static String urlhausBase = "https://urlhaus-api.abuse.ch/v1/";
    static String nvdBase = "https://services.nvd.nist.gov/rest/json/cves/2.0";
    static String epssBase = "https://api.first.org/data/v1/epss";

    private static final int MAX_AT_ONCE = 15;
    private static final long CACHE_TIME = 3600_000;

    static final class Answer {
        final Finding.Severity severity;
        final String text;

        Answer(Finding.Severity severity, String text) {
            this.severity = severity;
            this.text = text;
        }
    }

    private static final Map<String, Answer> cache = new LinkedHashMap<String, Answer>() {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Answer> eldest) {
            return size() > 200;
        }
    };
    private static long cacheStarted;

    private ThreatIntel() {
    }

    // ----------------------------------------------------------------- Keys

    private static JSONObject keys;

    private static File keysFile() {
        return new File(Vault.folder(), "keys");
    }

    static synchronized String key(String name) throws Exception {
        if (keys == null) {
            keys = keysFile().exists() ? new JSONObject(new String(Vault.read(keysFile()), "UTF-8")) : new JSONObject();
        }
        return keys.optString(name, "");
    }

    static synchronized void setKey(String name, String value) throws Exception {
        key(name); // Loads the other keys.
        keys.put(name, value.trim());
        try {
            Vault.write(keysFile(), keys.toString().getBytes("UTF-8"));
        } catch (Exception e) {
            keys = null;
            throw e;
        }
    }

    static synchronized void forget() {
        keys = null;
        synchronized (cache) {
            cache.clear();
        }
    }

    // ------------------------------------------------------------- Services

    private static String encode(String text) throws Exception {
        return URLEncoder.encode(text, "UTF-8").replace("+", "%20");
    }

    static String vtPath(String type, String value) throws Exception {
        switch (type) {
            case "ipv4": return "ip_addresses/" + encode(value);
            case "domain": return "domains/" + encode(value);
            case "md5":
            case "sha1":
            case "sha256": return "files/" + encode(value);
            case "url": return "urls/" + base64Url(value.getBytes(StandardCharsets.UTF_8));
            default: return null;
        }
    }

    // android.util.Base64 is not available in tests, java.util.Base64 on old phones.
    static String base64Url(byte[] data) {
        final String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        final StringBuilder result = new StringBuilder();
        for (int i = 0; i < data.length; i += 3) {
            final int left = Math.min(3, data.length - i);
            final int bits = (data[i] & 255) << 16 | (left > 1 ? (data[i + 1] & 255) << 8 : 0) | (left > 2 ? data[i + 2] & 255 : 0);
            for (int k = 0; k <= left; ++k) {
                result.append(alphabet.charAt((bits >> (18 - 6 * k)) & 63));
            }
        }
        return result.toString();
    }

    private static String day(long seconds) {
        final SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(new Date(seconds * 1000));
    }

    static Answer virusTotal(String type, String value, String key) throws Exception {
        final Http.Response response = Http.request("GET", vtBase + vtPath(type, value), null, null, "x-apikey", key, "Accept", "application/json");
        if (response.code == 404) {
            return new Answer(Finding.Severity.INFO, "VirusTotal: ещё не проверялся");
        }
        if (response.code != 200) {
            throw new Exception("VirusTotal: " + Http.error(response.code));
        }
        final JSONObject attributes = new JSONObject(response.body).getJSONObject("data").getJSONObject("attributes");
        final JSONObject stats = attributes.getJSONObject("last_analysis_stats");
        final int malicious = stats.optInt("malicious");
        final int suspicious = stats.optInt("suspicious");
        int total = malicious + suspicious + stats.optInt("harmless") + stats.optInt("undetected");
        final StringBuilder text = new StringBuilder("VirusTotal: ").append(malicious).append(" из ").append(total).append(" считают вредоносным");
        if (suspicious > 0) {
            text.append(", ").append(suspicious).append(" — подозрительным");
        }
        final JSONObject threat = attributes.optJSONObject("popular_threat_classification");
        if (threat != null && !threat.optString("suggested_threat_label").isEmpty()) {
            text.append("; ").append(threat.optString("suggested_threat_label"));
        }
        if (!attributes.optString("meaningful_name").isEmpty()) {
            text.append("; имя: ").append(attributes.optString("meaningful_name"));
        }
        if (type.equals("domain") && attributes.optLong("creation_date") > 0) {
            text.append("; домен создан ").append(day(attributes.optLong("creation_date")));
        }
        if (attributes.optLong("last_analysis_date") > 0) {
            text.append("; проверен ").append(day(attributes.optLong("last_analysis_date")));
        }
        return new Answer(malicious >= 5 ? Finding.Severity.CRITICAL : malicious >= 2 ? Finding.Severity.HIGH
            : malicious + suspicious > 0 ? Finding.Severity.WARNING : Finding.Severity.INFO, text.toString());
    }

    static Answer abuseIpDb(String ip, String key) throws Exception {
        final Http.Response response = Http.request("GET", abuseBase + "check?maxAgeInDays=90&ipAddress=" + encode(ip), null, null, "Key", key, "Accept", "application/json");
        if (response.code != 200) {
            throw new Exception("AbuseIPDB: " + Http.error(response.code));
        }
        final JSONObject data = new JSONObject(response.body).getJSONObject("data");
        final int score = data.optInt("abuseConfidenceScore");
        final StringBuilder text = new StringBuilder("AbuseIPDB: ").append(score).append("% уверенности, жалоб за 90 дней: ").append(data.optInt("totalReports"));
        if (!data.isNull("countryCode")) {
            text.append("; ").append(data.optString("countryCode"));
        }
        if (!data.isNull("isp")) {
            text.append("; ").append(data.optString("isp"));
        }
        if (!data.isNull("usageType")) {
            text.append("; ").append(data.optString("usageType"));
        }
        if (data.optBoolean("isTor")) {
            text.append("; узел Tor");
        }
        return new Answer(score >= 75 ? Finding.Severity.CRITICAL : score >= 40 ? Finding.Severity.HIGH
            : score >= 10 ? Finding.Severity.WARNING : Finding.Severity.INFO, text.toString());
    }

    static Answer urlhaus(String type, String value, String key) throws Exception {
        final String path;
        final String field;
        switch (type) {
            case "url": path = "url/"; field = "url"; break;
            case "md5": path = "payload/"; field = "md5_hash"; break;
            case "sha256": path = "payload/"; field = "sha256_hash"; break;
            default: path = "host/"; field = "host"; break;
        }
        final Http.Response response = Http.request("POST", urlhausBase + path, (field + "=" + encode(value)).getBytes(StandardCharsets.UTF_8),
            "application/x-www-form-urlencoded", "Auth-Key", key);
        if (response.code != 200) {
            throw new Exception("URLhaus: " + Http.error(response.code));
        }
        final JSONObject json = new JSONObject(response.body);
        final String status = json.optString("query_status");
        if (status.equals("no_results")) {
            return new Answer(Finding.Severity.INFO, "URLhaus: нет в базе");
        }
        if (!status.equals("ok")) {
            throw new Exception("URLhaus: " + status);
        }
        final StringBuilder text = new StringBuilder("URLhaus: распространяет вредоносное ПО");
        boolean online = json.optString("url_status").equals("online");
        final JSONArray urls = json.optJSONArray("urls");
        if (urls != null) {
            for (int i = 0; i < urls.length(); ++i) {
                online |= urls.getJSONObject(i).optString("url_status").equals("online");
            }
            text.append(", адресов: ").append(json.optString("url_count", String.valueOf(urls.length())));
        }
        if (!json.isNull("signature") && !json.optString("signature").isEmpty()) {
            text.append("; ").append(json.optString("signature"));
        }
        final JSONArray tags = json.optJSONArray("tags");
        if (tags != null && tags.length() > 0) {
            text.append("; ").append(tags.join(", ").replace("\"", ""));
        }
        text.append(online ? "; АКТИВЕН сейчас" : "; сейчас отключён");
        return new Answer(online ? Finding.Severity.CRITICAL : Finding.Severity.HIGH, text.toString());
    }

    // ------------------------------------------------------------------ CVE

    static final class CveCard {
        String id = "";
        String text = "";
        Finding.Severity severity = Finding.Severity.INFO;
    }

    static CveCard cve(String id) throws Exception {
        final Http.Response response = Http.request("GET", nvdBase + "?cveId=" + encode(id), null, null, "Accept", "application/json");
        if (response.code != 200) {
            throw new Exception("NVD: " + Http.error(response.code));
        }
        String epss = "";
        try {
            final Http.Response second = Http.request("GET", epssBase + "?cve=" + encode(id), null, null, "Accept", "application/json");
            epss = second.code == 200 ? second.body : "";
        } catch (java.io.IOException ignore) {
            // The card is useful without it.
        }
        return parseCve(id, response.body, epss);
    }

    static CveCard parseCve(String id, String nvd, String epss) throws Exception {
        final CveCard card = new CveCard();
        card.id = id;
        final JSONArray found = new JSONObject(nvd).optJSONArray("vulnerabilities");
        if (found == null || found.length() == 0) {
            card.text = "В базе NVD такого номера нет.";
            return card;
        }
        final JSONObject cve = found.getJSONObject(0).getJSONObject("cve");
        final StringBuilder text = new StringBuilder();
        double score = -1;
        final JSONObject metrics = cve.optJSONObject("metrics");
        for (String version : new String[] { "cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2" }) {
            final JSONArray list = metrics == null ? null : metrics.optJSONArray(version);
            if (list == null || list.length() == 0) {
                continue;
            }
            JSONObject best = list.getJSONObject(0);
            for (int i = 0; i < list.length(); ++i) {
                if (list.getJSONObject(i).optString("type").equals("Primary")) {
                    best = list.getJSONObject(i);
                    break;
                }
            }
            final JSONObject data = best.getJSONObject("cvssData");
            score = data.optDouble("baseScore", -1);
            text.append("CVSS ").append(data.optString("version")).append(": ").append(score).append(" ")
                .append(data.optString("baseSeverity", best.optString("baseSeverity"))).append('\n').append(data.optString("vectorString")).append('\n');
            break;
        }
        if (score < 0) {
            text.append("CVSS: оценки пока нет\n");
        }
        double probability = -1;
        if (!epss.isEmpty()) {
            final JSONArray data = new JSONObject(epss).optJSONArray("data");
            if (data != null && data.length() > 0) {
                probability = data.getJSONObject(0).optDouble("epss", -1);
                text.append(String.format(Locale.US, "EPSS: %.1f%% вероятность атак за 30 дней (выше, чем у %.0f%% уязвимостей)\n",
                    probability * 100, data.getJSONObject(0).optDouble("percentile", 0) * 100));
            }
        }
        final boolean exploited = !cve.optString("cisaExploitAdd").isEmpty();
        if (exploited) {
            text.append("🔴 CISA KEV: используется в реальных атаках (с ").append(cve.optString("cisaExploitAdd"))
                .append("), срок исправления ").append(cve.optString("cisaActionDue")).append('\n');
        } else {
            text.append("CISA KEV: в списке используемых в атаках нет\n");
        }
        final String published = cve.optString("published");
        text.append("Опубликовано: ").append(published.length() >= 10 ? published.substring(0, 10) : "—")
            .append(", статус: ").append(cve.optString("vulnStatus")).append('\n');
        final List<String> cwes = new ArrayList<>();
        final JSONArray weaknesses = cve.optJSONArray("weaknesses");
        for (int i = 0; weaknesses != null && i < weaknesses.length(); ++i) {
            final JSONArray names = weaknesses.getJSONObject(i).optJSONArray("description");
            for (int k = 0; names != null && k < names.length(); ++k) {
                final String name = names.getJSONObject(k).optString("value");
                if (name.startsWith("CWE-") && !cwes.contains(name)) {
                    cwes.add(name);
                }
            }
        }
        if (!cwes.isEmpty()) {
            text.append("Тип: ").append(Finding.join(", ", cwes)).append('\n');
        }
        final JSONArray descriptions = cve.optJSONArray("descriptions");
        for (int i = 0; descriptions != null && i < descriptions.length(); ++i) {
            if (descriptions.getJSONObject(i).optString("lang").equals("en")) {
                text.append('\n').append(descriptions.getJSONObject(i).optString("value")).append('\n');
                break;
            }
        }
        if (exploited && !cve.optString("cisaRequiredAction").isEmpty()) {
            text.append("\nЧто делать (CISA): ").append(cve.optString("cisaRequiredAction")).append('\n');
        }
        card.severity = exploited || probability >= 0.5 ? Finding.Severity.CRITICAL : score >= 9 ? Finding.Severity.HIGH
            : score >= 7 || probability >= 0.1 ? Finding.Severity.WARNING : score >= 0 ? Finding.Severity.NOTICE : Finding.Severity.INFO;
        card.text = text.toString();
        return card;
    }

    // ------------------------------------------------------------- Checking

    static boolean checkable(IocExtractor.Ioc ioc) {
        switch (ioc.type) {
            case "ipv4":
                return !UrlAnalyzer.isPrivateIp(ioc.value);
            case "url":
                return !UrlAnalyzer.isPrivateIp(UrlAnalyzer.analyze(ioc.value).asciiHost);
            case "domain":
            case "md5":
            case "sha1":
            case "sha256":
            case "cve":
                return true;
            default:
                return false;
        }
    }

    interface Call {
        Answer run() throws Exception;
    }

    private static void ask(String cacheKey, StringBuilder text, Finding.Severity[] max, Call call) {
        Answer answer;
        synchronized (cache) {
            if (System.currentTimeMillis() - cacheStarted > CACHE_TIME) {
                cache.clear();
                cacheStarted = System.currentTimeMillis();
            }
            answer = cache.get(cacheKey);
        }
        if (answer == null) {
            try {
                answer = call.run();
                synchronized (cache) {
                    cache.put(cacheKey, answer);
                }
            } catch (java.io.IOException e) {
                text.append("⚠ Нет связи: ").append(e.getMessage()).append('\n');
                return;
            } catch (Exception e) {
                text.append("⚠ ").append(e.getMessage()).append('\n');
                return;
            }
        }
        if (answer.severity.ordinal() > max[0].ordinal()) {
            max[0] = answer.severity;
        }
        text.append(answer.severity.mark).append(' ').append(answer.text).append('\n');
    }

    // Returns the text for the user; max[0] gets the worst verdict.
    static String check(List<IocExtractor.Ioc> iocs, String vt, String abuse, String urlhaus, Finding.Severity[] max) {
        final StringBuilder text = new StringBuilder();
        int checked = 0;
        for (IocExtractor.Ioc ioc : iocs) {
            if (!checkable(ioc)) {
                continue;
            }
            if (++checked > MAX_AT_ONCE) {
                text.append("Проверены первые ").append(MAX_AT_ONCE).append(" индикаторов.\n");
                break;
            }
            text.append(IocExtractor.defang(ioc)).append('\n');
            final int before = text.length();
            if (ioc.type.equals("cve")) {
                ask("cve" + ioc.value, text, max, () -> {
                    final CveCard card = cve(ioc.value);
                    return new Answer(card.severity, card.text.trim());
                });
            } else {
                if (!vt.isEmpty()) {
                    ask("vt" + ioc.type + ioc.value, text, max, () -> virusTotal(ioc.type, ioc.value, vt));
                }
                if (!abuse.isEmpty() && ioc.type.equals("ipv4")) {
                    ask("ab" + ioc.value, text, max, () -> abuseIpDb(ioc.value, abuse));
                }
                if (!urlhaus.isEmpty() && !ioc.type.equals("sha1")) {
                    ask("uh" + ioc.type + ioc.value, text, max, () -> urlhaus(ioc.type, ioc.value, urlhaus));
                }
            }
            if (text.length() == before) {
                text.append("— нет ключа для этой проверки\n");
            }
            text.append('\n');
        }
        return checked == 0 ? "Здесь нет индикаторов, которые можно проверить." : text.toString().trim();
    }

    static void show(Activity activity, List<IocExtractor.Ioc> iocs) {
        final AlertDialog progress = new AlertDialog(activity, AlertDialog.ALERT_TYPE_SPINNER);
        progress.setCanCancel(true);
        progress.show();
        SecGramUtils.net().postRunnable(() -> {
            String vt = "";
            String abuse = "";
            String urlhaus = "";
            String problem = "";
            try {
                vt = key(VT);
                abuse = key(ABUSEIPDB);
                urlhaus = key(URLHAUS);
            } catch (Throwable e) {
                FileLog.e(e);
                problem = "Ключи недоступны: " + e.getMessage() + "\n\n";
            }
            final Finding.Severity[] max = { Finding.Severity.INFO };
            final String text = problem + check(iocs, vt, abuse, urlhaus, max);
            final boolean noKeys = vt.isEmpty() && abuse.isEmpty() && urlhaus.isEmpty();
            AndroidUtilities.runOnUIThread(() -> {
                try {
                    progress.dismiss();
                } catch (Exception ignore) {
                }
                if (!AndroidUtilities.isSafeToShow(activity)) {
                    return;
                }
                final AlertDialog.Builder builder = new WorkDialog(activity)
                    .setTitle(max[0].mark + " Проверка индикаторов")
                    .setMessage(text)
                    .setPositiveButton("Закрыть", null)
                    .setNegativeButton("Копировать", (d, w) -> AndroidUtilities.addToClipboard(text));
                if (noKeys) {
                    builder.setNeutralButton("Ключи API", (d, w) -> showKeys());
                } else {
                    builder.setNeutralButton("В дело", (d, w) -> addToCase(activity, "Проверка индикаторов", text));
                }
                builder.show();
            });
        });
    }

    static void addToCase(Activity activity, String title, String text) {
        final Case.Item item = new Case.Item();
        item.type = "check";
        item.time = System.currentTimeMillis();
        item.title = title;
        item.text = text;
        CasesUi.addItem(activity, item);
    }

    // ------------------------------------------------------------- Settings

    private static final String[][] FIELDS = {
        { VT, "VirusTotal", "virustotal.com → профиль → API key" },
        { ABUSEIPDB, "AbuseIPDB", "abuseipdb.com → API" },
        { URLHAUS, "URLhaus (abuse.ch)", "auth.abuse.ch → Auth-Key" },
        { MISP_URL, "Адрес MISP", "https://misp.company.uz" },
        { MISP_KEY, "Ключ MISP", "MISP → My Profile → Auth keys" },
        { HIVE_URL, "Адрес TheHive", "https://thehive.company.uz" },
        { HIVE_KEY, "Ключ TheHive", "TheHive → Settings → API Key" },
    };

    static void showKeys() {
        SecGramPage.open(new SecGramPage<Map<String, String>>("Ключи и серверы") {
            @Override
            Map<String, String> load() throws Exception {
                final Map<String, String> result = new LinkedHashMap<>();
                for (String[] field : FIELDS) {
                    result.put(field[0], key(field[0]));
                }
                return result;
            }

            @Override
            void build(Map<String, String> values) {
                for (String[] field : FIELDS) {
                    final String value = values.get(field[0]);
                    final boolean address = field[0].endsWith("_url");
                    // The key itself is never shown again.
                    row(field[1], value.isEmpty() ? "Не задано · " + field[2] : address ? value : "Сохранён ••••" + value.substring(Math.max(0, value.length() - 4)),
                        () -> SecGramUtils.askText(activity(), field[1], field[2], address ? value : "", false, true, text -> {
                            if (address && !text.isEmpty() && !text.startsWith("https://")) {
                                SecGramUtils.toast("Нужен адрес https:// — иначе ключ можно перехватить");
                                return;
                            }
                            change(() -> setKey(field[0], text));
                        }));
                }
                info("Ключи зашифрованы и остаются на этом телефоне. Запрос уходит, только когда вы нажмёте «Проверить», и содержит только индикатор. Чтобы удалить ключ, сохраните пустое поле.\n\nВажно: индикаторы, отправленные в VirusTotal, могут увидеть другие пользователи сервиса.");
            }
        });
    }
}
