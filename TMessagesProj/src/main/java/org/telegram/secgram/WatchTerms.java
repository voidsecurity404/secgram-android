/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import java.net.IDN;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

// Lines of the watchlist:
//   word          the text contains it
//   re:expression regular expression
//   brand:me.uz   domains imitating me.uz (me.uz itself is ignored)
//   !…            the same, but important: with sound and on top
final class WatchTerms {

    static final class Term {
        String label = "";
        String text = "";
        Pattern pattern;
        String brand = "";
        boolean important;
    }

    static final class Hit {
        Term term;
        String found = "";
    }

    private static final Pattern DOMAIN = Pattern.compile("(?<![\\p{L}\\p{N}@-])(?:[\\p{L}\\p{N}](?:[\\p{L}\\p{N}-]{0,62})\\.)+[\\p{L}][\\p{L}\\p{N}-]{1,23}(?![\\p{L}\\p{N}-])");

    private WatchTerms() {
    }

    static List<Term> parse(String list) {
        final List<Term> result = new ArrayList<>();
        for (String line : list.split("\n")) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            final Term term = new Term();
            if (line.startsWith("!")) {
                term.important = true;
                line = line.substring(1).trim();
            }
            if (line.isEmpty()) {
                continue;
            }
            term.label = line;
            if (line.startsWith("re:")) {
                try {
                    term.pattern = Pattern.compile(line.substring(3).trim(), Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
                } catch (Exception e) {
                    continue; // The editor shows such lines to the user.
                }
            } else if (line.toLowerCase(Locale.ROOT).startsWith("brand:")) {
                term.brand = IocExtractor.refang(line.substring(6).trim()).toLowerCase(Locale.ROOT);
                if (term.brand.indexOf('.') <= 0) {
                    continue;
                }
            } else {
                term.text = IocExtractor.refang(line).toLowerCase(Locale.ROOT);
            }
            result.add(term);
        }
        return result;
    }

    // Lines which can't work, to warn when the list is saved.
    static List<String> wrongLines(String list) {
        final List<String> result = new ArrayList<>();
        for (String line : list.split("\n")) {
            final String value = line.trim();
            if (!value.isEmpty() && !value.startsWith("#") && parse(value).isEmpty()) {
                result.add(value);
            }
        }
        return result;
    }

    // Important terms win over ordinary ones.
    static Hit match(List<Term> terms, String text) {
        if (terms.isEmpty()) {
            return null;
        }
        final String refanged = IocExtractor.refang(text);
        final String lowered = refanged.toLowerCase(Locale.ROOT);
        Hit result = null;
        for (Term term : terms) {
            if (result != null && !term.important) {
                continue;
            }
            String found = null;
            if (term.pattern != null) {
                final Matcher m = term.pattern.matcher(refanged);
                if (m.find()) {
                    found = m.group();
                }
            } else if (!term.brand.isEmpty()) {
                found = imitation(lowered, term.brand);
            } else if (lowered.contains(term.text)) {
                found = term.text;
            }
            if (found == null) {
                continue;
            }
            result = new Hit();
            result.term = term;
            result.found = found;
            if (term.important) {
                break;
            }
        }
        return result;
    }

    // A domain in the text which looks like the brand's one, or null.
    static String imitation(String lowered, String brand) {
        final String own = UrlAnalyzer.registrableDomain(brand);
        final String name = own.substring(0, own.indexOf('.'));
        final Matcher m = DOMAIN.matcher(lowered);
        while (m.find()) {
            String host = m.group();
            if (host.contains("xn--")) {
                try {
                    host = IDN.toUnicode(host);
                } catch (Exception ignore) {
                }
            }
            if (UrlAnalyzer.registrableDomain(host).equals(own)) {
                continue;
            }
            final String[] labels = host.split("\\.");
            for (int i = 0; i < labels.length - 1; ++i) {
                if (similar(labels[i], name)) {
                    return m.group();
                }
            }
        }
        return null;
    }

    private static boolean similar(String label, String name) {
        final String a = UrlAnalyzer.normalizeLookalike(label);
        final String b = UrlAnalyzer.normalizeLookalike(name);
        if (a.equals(b) || name.length() >= 4 && a.contains(b)) {
            return true;
        }
        final int allowed = name.length() >= 9 ? 2 : name.length() >= 6 ? 1 : 0;
        return allowed > 0 && UrlAnalyzer.editDistance(a, b) <= allowed;
    }
}
