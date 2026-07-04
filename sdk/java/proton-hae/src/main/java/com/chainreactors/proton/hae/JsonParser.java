package com.chainreactors.proton.hae;

import com.chainreactors.proton.hae.model.Finding;
import com.chainreactors.proton.hae.model.Finding.Event;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

final class JsonParser {

    private JsonParser() {}

    static List<Finding> parseFindings(String json) {
        if (json == null || json.isEmpty() || "[]".equals(json.trim())) {
            return Collections.emptyList();
        }
        List<Finding> results = new ArrayList<>();
        int i = json.indexOf('[');
        if (i < 0) return results;
        i++;

        while (i < json.length()) {
            i = skipWS(json, i);
            if (i >= json.length() || json.charAt(i) == ']') break;
            if (json.charAt(i) == ',') { i++; continue; }
            if (json.charAt(i) == '{') {
                int end = matchBrace(json, i);
                if (end < 0) break;
                results.add(parseFinding(json.substring(i + 1, end)));
                i = end + 1;
            } else {
                i++;
            }
        }
        return results;
    }

    private static Finding parseFinding(String obj) {
        return new Finding(
                str(obj, "template_id"),
                str(obj, "template_name"),
                str(obj, "severity"),
                bool(obj, "matched"),
                bool(obj, "extracted"),
                parseEvents(obj),
                str(obj, "file"),
                str(obj, "class")
        );
    }

    private static List<Event> parseEvents(String obj) {
        int ki = obj.indexOf("\"events\"");
        if (ki < 0) return Collections.emptyList();
        int ai = obj.indexOf('[', ki);
        if (ai < 0) return Collections.emptyList();
        int ae = matchBracket(obj, ai);
        if (ae < 0) return Collections.emptyList();

        String arr = obj.substring(ai + 1, ae);
        List<Event> events = new ArrayList<>();
        int p = 0;
        while (p < arr.length()) {
            p = skipWS(arr, p);
            if (p >= arr.length()) break;
            if (arr.charAt(p) == ',') { p++; continue; }
            if (arr.charAt(p) == '{') {
                int end = matchBrace(arr, p);
                if (end < 0) break;
                String eo = arr.substring(p + 1, end);
                events.add(new Event(
                        str(eo, "type"), str(eo, "name"), str(eo, "rule"),
                        str(eo, "value"), integer(eo, "line"), integer(eo, "offset")));
                p = end + 1;
            } else {
                p++;
            }
        }
        return events;
    }

    // ─── primitives ───

    private static String str(String obj, String key) {
        String needle = "\"" + key + "\"";
        int ki = obj.indexOf(needle);
        if (ki < 0) return null;
        int ci = obj.indexOf(':', ki + needle.length());
        if (ci < 0) return null;
        int vi = skipWS(obj, ci + 1);
        if (vi >= obj.length() || obj.charAt(vi) != '"') return null;
        return readQuoted(obj, vi);
    }

    private static int integer(String obj, String key) {
        String needle = "\"" + key + "\"";
        int ki = obj.indexOf(needle);
        if (ki < 0) return 0;
        int ci = obj.indexOf(':', ki + needle.length());
        if (ci < 0) return 0;
        int vi = skipWS(obj, ci + 1);
        int end = vi;
        while (end < obj.length() && (Character.isDigit(obj.charAt(end)) || obj.charAt(end) == '-')) end++;
        if (end == vi) return 0;
        try { return Integer.parseInt(obj.substring(vi, end)); } catch (NumberFormatException e) { return 0; }
    }

    private static boolean bool(String obj, String key) {
        String needle = "\"" + key + "\"";
        int ki = obj.indexOf(needle);
        if (ki < 0) return false;
        int ci = obj.indexOf(':', ki + needle.length());
        if (ci < 0) return false;
        int vi = skipWS(obj, ci + 1);
        return vi + 4 <= obj.length() && obj.substring(vi, vi + 4).equals("true");
    }

    private static String readQuoted(String s, int start) {
        StringBuilder sb = new StringBuilder();
        for (int i = start + 1; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char n = s.charAt(++i);
                switch (n) {
                    case '"': case '\\': case '/': sb.append(n); break;
                    case 'n': sb.append('\n'); break;
                    case 'r': sb.append('\r'); break;
                    case 't': sb.append('\t'); break;
                    default: sb.append('\\').append(n);
                }
            } else if (c == '"') {
                return sb.toString();
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static int skipWS(String s, int i) {
        while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++;
        return i;
    }

    private static int matchBrace(String s, int open) {
        int depth = 0;
        for (int i = open; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"') { i = skipQuoted(s, i); continue; }
            if (c == '{') depth++;
            if (c == '}') { depth--; if (depth == 0) return i; }
        }
        return -1;
    }

    private static int matchBracket(String s, int open) {
        int depth = 0;
        for (int i = open; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"') { i = skipQuoted(s, i); continue; }
            if (c == '[') depth++;
            if (c == ']') { depth--; if (depth == 0) return i; }
        }
        return -1;
    }

    private static int skipQuoted(String s, int start) {
        for (int i = start + 1; i < s.length(); i++) {
            if (s.charAt(i) == '\\') { i++; continue; }
            if (s.charAt(i) == '"') return i;
        }
        return s.length();
    }
}
