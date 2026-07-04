package com.chainreactors.proton.hae;

import com.chainreactors.proton.hae.HaERuleConverter.HaERule;
import com.chainreactors.proton.hae.model.Finding;
import com.chainreactors.proton.hae.model.Finding.Event;
import com.chainreactors.proton.hae.model.MatchResult;
import com.sun.jna.Pointer;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

public class ProtonHaEEngine implements AutoCloseable {

    static final int FLAG_FULL_MATCH      = 1;
    static final int FLAG_SKIP_VALIDATION = 2;

    private final ProtonHaELibrary lib;
    private final Map<String, ScopeScanner> scopeScanners = new LinkedHashMap<>();
    private List<HaERule> currentRules;

    public ProtonHaEEngine() {
        this.lib = NativeLoader.load();
    }

    public ProtonHaEEngine(String nativeLibPath) {
        this.lib = NativeLoader.load(nativeLibPath);
    }

    public String version() {
        Pointer p = lib.ProtonVersion();
        try {
            return p.getString(0, "UTF-8");
        } finally {
            lib.ProtonFreeString(p);
        }
    }

    public void loadRules(String rulesJson) {
        close();
        currentRules = HaERuleConverter.parseRulesJson(rulesJson);
        buildScopeScanners(currentRules);
    }

    public int updateRules(String rulesJson) {
        close();
        currentRules = HaERuleConverter.parseRulesJson(rulesJson);
        buildScopeScanners(currentRules);
        return currentRules.size();
    }

    public List<MatchResult> match(String msgType, String header, String body, String firstLine) {
        List<MatchResult> results = new ArrayList<>();

        for (Map.Entry<String, ScopeScanner> entry : scopeScanners.entrySet()) {
            String scope = entry.getKey();
            ScopeScanner ss = entry.getValue();

            String content = HaERuleConverter.resolveScope(scope, msgType, header, body, firstLine);
            if (content == null || content.isEmpty()) continue;

            byte[] data = content.getBytes(StandardCharsets.UTF_8);
            int handle = ss.handle.get();
            if (handle <= 0) continue;

            Pointer p = lib.ProtonFindAll(handle, data, data.length, "http",
                    FLAG_FULL_MATCH | FLAG_SKIP_VALIDATION);
            String json;
            try {
                json = p.getString(0, "UTF-8");
            } finally {
                lib.ProtonFreeString(p);
            }

            List<Finding> findings = JsonParser.parseFindings(json);
            for (Finding f : findings) {
                RuleMeta meta = ss.metaByName.get(f.getTemplateName());
                if (meta == null) {
                    meta = new RuleMeta(f.getTemplateName(), "gray", scope, null);
                }

                Set<String> seen = new LinkedHashSet<>();
                for (Event ev : f.getEvents()) {
                    String val = ev.getValue();
                    if (val == null || val.isEmpty()) continue;
                    if (meta.sRegex != null && !meta.sRegex.matcher(val).find()) continue;
                    seen.add(val);
                }
                if (!seen.isEmpty()) {
                    List<String> vals = new ArrayList<>(seen);
                    results.add(new MatchResult(meta.name, meta.color, vals, meta.scope, vals.size()));
                }
            }
        }

        return results;
    }

    public String matchJson(String msgType, String header, String body, String firstLine) {
        List<MatchResult> results = match(msgType, header, body, firstLine);
        if (results.isEmpty()) return "[]";
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < results.size(); i++) {
            if (i > 0) sb.append(',');
            MatchResult r = results.get(i);
            sb.append("{\"name\":\"").append(jsonEscape(r.getName()))
              .append("\",\"color\":\"").append(jsonEscape(r.getColor()))
              .append("\",\"data\":[");
            for (int j = 0; j < r.getData().size(); j++) {
                if (j > 0) sb.append(',');
                sb.append('"').append(jsonEscape(r.getData().get(j))).append('"');
            }
            sb.append("],\"scope\":\"").append(jsonEscape(r.getScope()))
              .append("\",\"count\":").append(r.getCount()).append('}');
        }
        sb.append(']');
        return sb.toString();
    }

    public List<Finding> findAll(byte[] data, String label) {
        return findAll(data, label, 0);
    }

    public List<Finding> findAll(byte[] data, String label, int flags) {
        List<Finding> all = new ArrayList<>();
        for (ScopeScanner ss : scopeScanners.values()) {
            int handle = ss.handle.get();
            if (handle <= 0) continue;
            Pointer p = lib.ProtonFindAll(handle, data, data.length, label, flags);
            String json;
            try {
                json = p.getString(0, "UTF-8");
            } finally {
                lib.ProtonFreeString(p);
            }
            all.addAll(JsonParser.parseFindings(json));
        }
        return all;
    }

    public boolean isLoaded() {
        return !scopeScanners.isEmpty();
    }

    @Override
    public void close() {
        for (ScopeScanner ss : scopeScanners.values()) {
            int h = ss.handle.getAndSet(0);
            if (h > 0) lib.ProtonFreeScanner(h);
        }
        scopeScanners.clear();
    }

    // ─── Internal ───

    private void buildScopeScanners(List<HaERule> rules) {
        Map<String, List<HaERule>> grouped = HaERuleConverter.groupByScope(rules);

        for (Map.Entry<String, List<HaERule>> entry : grouped.entrySet()) {
            String scope = entry.getKey();
            List<HaERule> scopeRules = entry.getValue();

            String yaml = HaERuleConverter.toProtonYAML(scopeRules);
            byte[] yamlBytes = yaml.getBytes(StandardCharsets.UTF_8);
            int handle = lib.ProtonLoadTemplate(yamlBytes, yamlBytes.length);
            if (handle <= 0) continue;

            Map<String, RuleMeta> meta = new LinkedHashMap<>();
            for (HaERule r : scopeRules) {
                Pattern sRegex = null;
                if (r.sRegex != null && !r.sRegex.isEmpty()) {
                    String sp = r.sRegex;
                    if (!r.sensitive) sp = "(?i)" + sp;
                    try { sRegex = Pattern.compile(sp); } catch (Exception ignored) {}
                }
                meta.put(r.name, new RuleMeta(r.name, r.color, scope, sRegex));
            }

            scopeScanners.put(scope, new ScopeScanner(new AtomicInteger(handle), meta));
        }
    }

    private static String jsonEscape(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':  sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:   sb.append(c);
            }
        }
        return sb.toString();
    }

    private static final class ScopeScanner {
        final AtomicInteger handle;
        final Map<String, RuleMeta> metaByName;

        ScopeScanner(AtomicInteger handle, Map<String, RuleMeta> metaByName) {
            this.handle = handle;
            this.metaByName = metaByName;
        }
    }

    private static final class RuleMeta {
        final String name;
        final String color;
        final String scope;
        final Pattern sRegex;

        RuleMeta(String name, String color, String scope, Pattern sRegex) {
            this.name = name;
            this.color = color;
            this.scope = scope;
            this.sRegex = sRegex;
        }
    }
}
