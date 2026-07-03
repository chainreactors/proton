package demo;

import com.dylibso.chicory.experimental.aot.AotMachine;
import com.dylibso.chicory.runtime.ExportFunction;
import com.dylibso.chicory.runtime.ImportValues;
import com.dylibso.chicory.runtime.Instance;
import com.dylibso.chicory.runtime.Memory;
import com.dylibso.chicory.wasi.WasiExitException;
import com.dylibso.chicory.wasi.WasiOptions;
import com.dylibso.chicory.wasi.WasiPreview1;
import com.dylibso.chicory.wasm.Parser;
import com.dylibso.chicory.wasm.WasmModule;
import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Full benchmark: Java NFA vs Native Scanner vs WASM Scanner vs WASM Raw.
 * Sparse data, 30 and 1023 rules.
 */
public class Benchmark {

    record Rule(String name, String fRegex, boolean sensitive, String color) {}

    static final List<Rule> RULES_30 = List.of(
        new Rule("Shiro",           "(=deleteMe|rememberMe=)",                              true,  "green"),
        new Rule("JWT",             "(eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9._-]{10,})",       true,  "green"),
        new Rule("Swagger UI",      "(swagger-ui\\.html|Swagger UI|swaggerUi|swaggerVersion)", false, "red"),
        new Rule("Ueditor",         "(ueditor\\.(config|all)\\.js)",                        false, "green"),
        new Rule("Druid",           "(Druid Stat Index)",                                   false, "orange"),
        new Rule("Vite DevMode",    "(/@vite/client)",                                      false, "red"),
        new Rule("Java Deser",      "(javax\\.faces\\.ViewState)",                          false, "yellow"),
        new Rule("URL as Value",    "(=(https?)://)",                                       false, "cyan"),
        new Rule("Upload Form",     "(type=\"file\")",                                      false, "yellow"),
        new Rule("Passwd File",     "(/root:/bin/bash)",                                    true,  "red"),
        new Rule("Email",           "([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,5})",  false, "yellow"),
        new Rule("IDCard",          "(\\d{6}(18|19|20)\\d{2}(0[1-9]|1[012])([012]\\d|3[01])\\d{3}[\\dXx])", true, "orange"),
        new Rule("Phone",           "(1[3-9]\\d{9})",                                       true,  "orange"),
        new Rule("Internal IP",     "((10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})|(192\\.168\\.\\d{1,3}\\.\\d{1,3}))", true, "cyan"),
        new Rule("MAC",             "([a-fA-F0-9]{2}(:[a-fA-F0-9]{2}){5})",                true,  "green"),
        new Rule("Cloud Key",       "(access[-_]?key[-_]?(id|secret)|LTAI[a-z0-9]{12,20})", false, "yellow"),
        new Rule("Password",        "(password|passwd|pwd)\\s*[:=]\\s*[\"'][^\"']+[\"']",   false, "yellow"),
        new Rule("JDBC",            "(jdbc:[a-z:]+://[a-z0-9.\\-_:;=/@?,&]+)",              false, "yellow"),
        new Rule("Private Key",     "(-----BEGIN [A-Z ]+ PRIVATE KEY-----)",                true,  "red"),
        new Rule("Auth Header",     "((basic|bearer) [a-zA-Z0-9_.=+/-]{5,100})",            false, "yellow"),
        new Rule("GitHub PAT",      "(ghp_[A-Za-z0-9_]{36}|github_pat_[A-Za-z0-9_]{82})",  true,  "red"),
        new Rule("Slack Webhook",   "(hooks\\.slack\\.com/services/[A-Za-z0-9/]+)",         true,  "red"),
        new Rule("Stripe Key",      "(sk_live_[A-Za-z0-9]{24,})",                           true,  "red"),
        new Rule("Google API",      "(AIza[A-Za-z0-9_-]{35})",                              true,  "red"),
        new Rule("NPM Token",       "(npm_[A-Za-z0-9]{36})",                                true,  "red"),
        new Rule("Linkfinder",      "((?:/|\\.\\./|\\./)[^\"'><,;|()\\s]{2,})",             true,  "gray"),
        new Rule("URL Schemes",     "(([a-zA-Z][a-zA-Z0-9+.-]*)://[^\\s\"'<>]{5,})",       true,  "gray"),
        new Rule("Debug Params",    "(debug=|admin=|test=|root=|exec=|shell=)",             false, "cyan"),
        new Rule("Source Map",      "(\\.js\\.map|\\.css\\.map)",                           false, "green"),
        new Rule("Windows Path",    "([a-zA-Z]:\\\\[^\\s\"'<>|*?]+)",                       true,  "green")
    );

    static String buildSparseData(int lines) {
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n");
        for (int i = 0; i < lines; i++) {
            if (i == 5)       sb.append("Set-Cookie: rememberMe=deleteMe\n");
            else if (i == 15) sb.append("admin@example.com\n");
            else if (i == 25) sb.append("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0\n");
            else if (i == 50) sb.append("server: 192.168.1.100\n");
            else              sb.append("Lorem ipsum dolor sit amet, consectetur adipiscing elit. Sed do eiusmod tempor.\n");
        }
        return sb.toString();
    }

    // ═══ Java NFA ═══
    static List<Pattern> compileJava(List<Rule> rules) {
        List<Pattern> p = new ArrayList<>();
        for (Rule r : rules) {
            try { p.add(Pattern.compile(r.fRegex, r.sensitive ? 0 : Pattern.CASE_INSENSITIVE)); }
            catch (Exception e) { p.add(null); }
        }
        return p;
    }
    static int javaMatch(List<Pattern> patterns, String content) {
        int t = 0;
        for (Pattern p : patterns) { if (p == null) continue; Matcher m = p.matcher(content); while (m.find()) t++; }
        return t;
    }

    // ═══ JNA ═══
    public interface ProtonLib extends Library {
        int ProtonLoadRules(byte[] data, int length);
        Pointer ProtonMatchScanner(byte[] data, int length);
        void ProtonFreeString(Pointer s);
    }
    static ProtonLib nativeLib;
    static void nativeMatchScanner(String c) {
        byte[] d = c.getBytes(StandardCharsets.UTF_8);
        Pointer p = nativeLib.ProtonMatchScanner(d, d.length);
        nativeLib.ProtonFreeString(p);
    }

    // ═══ WASM ═══
    static class Wasm {
        final Memory memory;
        final ExportFunction allocFn, loadRulesFn, matchRawFn, matchScannerFn, resultLenFn, getResultFn;
        Wasm(String path) {
            WasmModule module = Parser.parse(new File(path));
            WasiPreview1 wasi = WasiPreview1.builder().withOptions(WasiOptions.builder().build()).build();
            Instance inst = Instance.builder(module)
                .withImportValues(ImportValues.builder().withFunctions(Arrays.asList(wasi.toHostFunctions())).build())
                .withStart(false).build();
            try { inst.export("_start").apply(); } catch (WasiExitException e) { if (e.exitCode()!=0) throw new RuntimeException(); }
            memory = inst.memory();
            allocFn = inst.export("alloc");
            loadRulesFn = inst.export("load_rules");
            matchRawFn = inst.export("match_raw");
            matchScannerFn = inst.export("match_scanner");
            resultLenFn = inst.export("result_len");
            getResultFn = inst.export("get_result");
        }
        void loadRules(String json) { byte[] d = json.getBytes(StandardCharsets.UTF_8); long[] m = allocFn.apply((long)d.length); memory.write((int)m[0],d); loadRulesFn.apply(m[0],(long)d.length); }
        String call(ExportFunction fn, String content) {
            byte[] d = content.getBytes(StandardCharsets.UTF_8);
            long[] m = allocFn.apply((long)d.length); memory.write((int)m[0],d);
            fn.apply(m[0],(long)d.length);
            int len=(int)resultLenFn.apply()[0]; int ptr=(int)getResultFn.apply()[0];
            if(ptr==0||len==0) return "[]";
            return new String(memory.readBytes(ptr,len),StandardCharsets.UTF_8);
        }
        void matchRaw(String c) { call(matchRawFn, c); }
        void matchScanner(String c) { call(matchScannerFn, c); }
    }

    // ═══ Bench ═══
    static long bench(Runnable fn, int warmup, int runs) {
        for (int i = 0; i < warmup; i++) fn.run();
        long t0 = System.nanoTime();
        for (int i = 0; i < runs; i++) fn.run();
        return (System.nanoTime() - t0) / runs;
    }

    static List<Rule> loadFullRules(String path) throws IOException {
        String json = Files.readString(Path.of(path));
        List<Rule> rules = new ArrayList<>();
        int idx = 0;
        while ((idx = json.indexOf("\"f_regex\"", idx)) != -1) {
            String name = extractField(json, "name", idx-200, idx);
            String fRegex = extractField(json, "f_regex", idx, idx+2000);
            String sensitive = extractField(json, "sensitive", idx, idx+2200);
            String color = extractField(json, "color", idx, idx+2200);
            if (fRegex != null && !fRegex.isEmpty())
                rules.add(new Rule(name!=null?name:"r-"+rules.size(), unescape(fRegex), "true".equals(sensitive), color!=null?color:"gray"));
            idx += 10;
        }
        return rules;
    }

    static String extractField(String json, String field, int s, int e) {
        s=Math.max(0,s); e=Math.min(json.length(),e); String r=json.substring(s,e);
        String k="\""+field+"\""; int ki=r.indexOf(k); if(ki<0)return null;
        int ci=r.indexOf(":",ki+k.length()); if(ci<0)return null;
        int vi=ci+1; while(vi<r.length()&&r.charAt(vi)==' ')vi++;
        if(vi>=r.length())return null;
        if(r.charAt(vi)=='"'){int ei=vi+1;while(ei<r.length()){if(r.charAt(ei)=='\\'){ei+=2;continue;}if(r.charAt(ei)=='"')break;ei++;}return r.substring(vi+1,ei);}
        int ei=vi;while(ei<r.length()&&r.charAt(ei)!=','&&r.charAt(ei)!='}')ei++;return r.substring(vi,ei).trim();
    }
    static String unescape(String s){return s.replace("\\\\","\\").replace("\\\"","\"").replace("\\n","\n").replace("\\t","\t");}
    static String escapeJson(String s){StringBuilder b=new StringBuilder();for(char c:s.toCharArray()){switch(c){case '\\'->b.append("\\\\");case '"'->b.append("\\\"");case '\n'->b.append("\\n");default->b.append(c);}}return b.toString();}
    static String buildRulesJson(List<Rule> rules){StringBuilder sb=new StringBuilder("{\"rules\":[{\"group\":\"A\",\"rule\":[");for(int i=0;i<rules.size();i++){Rule r=rules.get(i);if(i>0)sb.append(",");sb.append("{\"name\":\"").append(r.name).append("\",\"loaded\":true,\"f_regex\":\"").append(escapeJson(r.fRegex)).append("\",\"s_regex\":\"\",\"format\":\"{0}\",\"color\":\"").append(r.color).append("\",\"scope\":\"any\",\"sensitive\":").append(r.sensitive).append("}");}sb.append("]}]}");return sb.toString();}
    static String fmtB(int b){if(b<1024)return b+"B";if(b<1048576)return String.format("%.1fKB",b/1024.0);return String.format("%.1fMB",b/1048576.0);}

    static void runSuite(String label, List<Rule> rules, String rulesJson, Wasm wasm) {
        System.out.printf("\n  ═══ %s (%d rules) ═══\n\n", label, rules.size());
        List<Pattern> jp = compileJava(rules);
        byte[] rj = rulesJson.getBytes(StandardCharsets.UTF_8);
        int nl = nativeLib.ProtonLoadRules(rj, rj.length);
        wasm.loadRules(rulesJson);
        System.out.printf("  Loaded — Java: %d, Native: %d, WASM: ok%n%n", jp.stream().filter(Objects::nonNull).count(), nl);

        System.out.printf("  %-16s %10s %10s %12s │ %8s %8s%n", "Data", "Java NFA", "Nat.Scan", "WASM.Scan", "Nat/J", "WASM/J");
        System.out.println("  " + "─".repeat(72));

        for (int lines : new int[]{100, 1000, 10000}) {
            String data = buildSparseData(lines);
            int w = lines <= 1000 ? 2 : 1, r = lines <= 1000 ? 5 : 2;

            long javaNs = bench(() -> javaMatch(jp, data), w, r);
            long natNs  = bench(() -> nativeMatchScanner(data), w, r);
            long wasmNs = bench(() -> wasm.matchScanner(data), w, r);

            System.out.printf("  %-16s %8.1f ms %8.1f ms %10.1f ms │ %7.2fx %7.2fx%n",
                lines+"L/"+fmtB(data.length()), javaNs/1e6, natNs/1e6, wasmNs/1e6,
                natNs/(double)javaNs, wasmNs/(double)javaNs);
            System.out.flush();
        }
    }

    public static void main(String[] args) throws IOException {
        String soPath   = args.length > 0 ? args[0] : "/tmp/libproton-demo.so";
        String wasmPath = args.length > 1 ? args[1] : "/tmp/proton-demo.wasm";
        String fullPath = args.length > 2 ? args[2] : "/tmp/full-rules.json";

        System.out.println("╔═══════════════════════════════════════════════════════════════╗");
        System.out.println("║  Java NFA  vs  Native Scanner  vs  WASM AOT Scanner          ║");
        System.out.println("╚═══════════════════════════════════════════════════════════════╝");

        nativeLib = Native.load(soPath, ProtonLib.class);
        System.out.print("  Loading WASM AOT... "); long t0=System.nanoTime();
        Wasm wasm = new Wasm(wasmPath);
        System.out.printf("%.1f s%n", (System.nanoTime()-t0)/1e9);

        runSuite("30 rules", RULES_30, buildRulesJson(RULES_30), wasm);

        List<Rule> full = loadFullRules(fullPath);
        String fullJson = Files.readString(Path.of(fullPath));
        runSuite(full.size() + " rules (full)", full, fullJson, wasm);

        System.out.println("\n  Done.");
    }
}
