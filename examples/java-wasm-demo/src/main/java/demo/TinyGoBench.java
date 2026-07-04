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

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Java NFA vs TinyGo WASM (563KB, 192KB initial memory)
 */
public class TinyGoBench {

    record Rule(String name, String fRegex, boolean sensitive, String color) {}

    static final List<Rule> RULES_30 = List.of(
        new Rule("Shiro",       "(=deleteMe|rememberMe=)",                              true,  "green"),
        new Rule("JWT",         "(eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9._-]{10,})",       true,  "green"),
        new Rule("Swagger",     "(swagger-ui\\.html|Swagger UI|swaggerUi)",             false, "red"),
        new Rule("Ueditor",     "(ueditor\\.(config|all)\\.js)",                        false, "green"),
        new Rule("Druid",       "(Druid Stat Index)",                                   false, "orange"),
        new Rule("Email",       "([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,5})",  false, "yellow"),
        new Rule("Phone",       "(1[3-9]\\d{9})",                                       true,  "orange"),
        new Rule("Internal IP", "((10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})|(192\\.168\\.\\d{1,3}\\.\\d{1,3}))", true, "cyan"),
        new Rule("Cloud Key",   "(access[-_]?key[-_]?(id|secret)|LTAI[a-z0-9]{12,20})", false, "yellow"),
        new Rule("Password",    "(password|passwd|pwd)\\s*[:=]\\s*[\"'][^\"']+[\"']",   false, "yellow"),
        new Rule("JDBC",        "(jdbc:[a-z:]+://[a-z0-9.\\-_:;=/@?,&]+)",              false, "yellow"),
        new Rule("Private Key", "(-----BEGIN [A-Z ]+ PRIVATE KEY-----)",                true,  "red"),
        new Rule("Auth",        "((basic|bearer) [a-zA-Z0-9_.=+/-]{5,100})",            false, "yellow"),
        new Rule("GitHub PAT",  "(ghp_[A-Za-z0-9_]{36})",                               true,  "red"),
        new Rule("Slack",       "(hooks\\.slack\\.com/services/[A-Za-z0-9/]+)",         true,  "red"),
        new Rule("Stripe",      "(sk_live_[A-Za-z0-9]{24,})",                           true,  "red"),
        new Rule("Google API",  "(AIza[A-Za-z0-9_-]{35})",                              true,  "red"),
        new Rule("NPM Token",   "(npm_[A-Za-z0-9]{36})",                                true,  "red"),
        new Rule("Linkfinder",  "((?:/|\\.\\./|\\./)[^\"'><,;|()\\s]{2,})",             true,  "gray"),
        new Rule("URL Scheme",  "(([a-zA-Z][a-zA-Z0-9+.-]*)://[^\\s\"'<>]{5,})",       true,  "gray"),
        new Rule("Debug Params","(debug=|admin=|test=|root=|exec=|shell=)",             false, "cyan"),
        new Rule("Source Map",  "(\\.js\\.map|\\.css\\.map)",                           false, "green"),
        new Rule("Win Path",    "([a-zA-Z]:\\\\[^\\s\"'<>|*?]+)",                       true,  "green"),
        new Rule("Java Deser",  "(javax\\.faces\\.ViewState)",                          false, "yellow"),
        new Rule("Upload",      "(type=\"file\")",                                      false, "yellow"),
        new Rule("MAC",         "([a-fA-F0-9]{2}(:[a-fA-F0-9]{2}){5})",                true,  "green"),
        new Rule("IDCard",      "(\\d{6}(18|19|20)\\d{2}(0[1-9]|1[012])([012]\\d|3[01])\\d{3}[\\dXx])", true, "orange"),
        new Rule("Vite Dev",    "(/@vite/client)",                                      false, "red"),
        new Rule("Passwd File", "(/root:/bin/bash)",                                    true,  "red"),
        new Rule("URL Value",   "(=(https?)://)",                                       false, "cyan")
    );

    static String buildSparseData(int lines) {
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n");
        for (int i = 0; i < lines; i++) {
            if (i == 5)       sb.append("Set-Cookie: rememberMe=deleteMe\n");
            else if (i == 15) sb.append("admin@example.com\n");
            else if (i == 25) sb.append("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0\n");
            else if (i == 50) sb.append("server: 192.168.1.100\n");
            else              sb.append("Lorem ipsum dolor sit amet, consectetur adipiscing elit tempor.\n");
        }
        return sb.toString();
    }

    // Java NFA
    static List<Pattern> javaPatterns;
    static void javaCompile() {
        javaPatterns = new ArrayList<>();
        for (Rule r : RULES_30) {
            try { javaPatterns.add(Pattern.compile(r.fRegex, r.sensitive ? 0 : Pattern.CASE_INSENSITIVE)); }
            catch (Exception e) { javaPatterns.add(null); }
        }
    }
    static int javaMatch(String content) {
        int t = 0;
        for (Pattern p : javaPatterns) { if (p == null) continue; Matcher m = p.matcher(content); while (m.find()) t++; }
        return t;
    }

    // TinyGo WASM engine
    static class TinyGoEngine {
        final Memory memory;
        final ExportFunction allocFn, loadFn, matchFn;

        TinyGoEngine(String path, boolean aot) {
            WasmModule module = Parser.parse(new File(path));
            WasiPreview1 wasi = WasiPreview1.builder().withOptions(WasiOptions.builder().build()).build();
            Instance.Builder b = Instance.builder(module)
                .withImportValues(ImportValues.builder().withFunctions(Arrays.asList(wasi.toHostFunctions())).build())
                .withStart(false);
            if (aot) b = b.withMachineFactory(AotMachine::new);
            b = b.withMemoryLimits(new com.dylibso.chicory.wasm.types.MemoryLimits(3, 8192));
            Instance inst = b.build();
            try { inst.export("_initialize").apply(); }
            catch (Exception e) { /* ok */ }
            memory = inst.memory();
            allocFn = inst.export("proton_alloc");
            loadFn = inst.export("proton_load_rules");
            matchFn = inst.export("proton_match");
        }

        int loadRules(String json) {
            byte[] d = json.getBytes(StandardCharsets.UTF_8);
            long[] mem = allocFn.apply((long) d.length);
            int ptr = (int) mem[0];
            memory.write(ptr, d);
            long[] ret = loadFn.apply((long) ptr, (long) d.length);
            return (int) ret[0];
        }

        String match(String content) {
            byte[] d = content.getBytes(StandardCharsets.UTF_8);
            long[] mem = allocFn.apply((long) d.length);
            int ptr = (int) mem[0];
            memory.write(ptr, d);
            // proton_match returns *byte, needs outLen as pointer
            long[] outLenMem = allocFn.apply(4L);
            int outLenPtr = (int) outLenMem[0];
            long[] ret = matchFn.apply((long) ptr, (long) d.length, (long) outLenPtr);
            int resultPtr = (int) ret[0];
            int resultLen = memory.readInt(outLenPtr);
            if (resultPtr == 0 || resultLen == 0) return "[]";
            return new String(memory.readBytes(resultPtr, resultLen), StandardCharsets.UTF_8);
        }
    }

    static long bench(Runnable fn, int warmup, int runs) {
        for (int i = 0; i < warmup; i++) fn.run();
        long t0 = System.nanoTime();
        for (int i = 0; i < runs; i++) fn.run();
        return (System.nanoTime() - t0) / runs;
    }

    public static void main(String[] args) {
        String wasmPath = args.length > 0 ? args[0] : "/tmp/libproton-tinygo.wasm";

        System.out.println("╔═════════════════════════════════════════════════════╗");
        System.out.println("║  Java NFA  vs  TinyGo WASM (563KB, 192KB memory)   ║");
        System.out.println("╚═════════════════════════════════════════════════════╝\n");

        javaCompile();

        System.out.print("  TinyGo WASM AOT load... ");
        long t0 = System.nanoTime();
        TinyGoEngine engine = new TinyGoEngine(wasmPath, true);
        System.out.printf("%.0f ms%n", (System.nanoTime() - t0) / 1e6);

        String rulesJson = buildRulesJson();
        int loaded = engine.loadRules(rulesJson);
        System.out.println("  Rules loaded: " + loaded);

        // Correctness
        String small = buildSparseData(100);
        System.out.println("  Java matches:  " + javaMatch(small));
        String wasmResult = engine.match(small);
        System.out.println("  WASM result:   " + wasmResult.substring(0, Math.min(70, wasmResult.length())) + "...\n");

        System.out.printf("  %-16s %10s %10s │ %8s%n", "Data", "Java NFA", "TinyGo", "Ratio");
        System.out.println("  " + "─".repeat(52));

        for (int lines : new int[]{100, 1000, 10000}) {
            String data = buildSparseData(lines);
            int w = lines <= 1000 ? 3 : 1, r = lines <= 1000 ? 10 : 3;
            long javaNs = bench(() -> javaMatch(data), w, r);
            long wasmNs = bench(() -> engine.match(data), w, r);
            System.out.printf("  %-16s %8.2f ms %8.2f ms │ %7.2fx%n",
                lines + "L/" + (data.length()/1024) + "KB",
                javaNs/1e6, wasmNs/1e6, wasmNs/(double)javaNs);
            System.out.flush();
        }
        System.out.println("\n  Done.");
    }

    static String escapeJson(String s) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            switch (c) { case '\\' -> b.append("\\\\"); case '"' -> b.append("\\\""); default -> b.append(c); }
        }
        return b.toString();
    }

    static String buildRulesJson() {
        StringBuilder sb = new StringBuilder("{\"rules\":[{\"group\":\"A\",\"rule\":[");
        for (int i = 0; i < RULES_30.size(); i++) {
            Rule r = RULES_30.get(i);
            if (i > 0) sb.append(",");
            sb.append("{\"name\":\"").append(r.name).append("\",\"loaded\":true,\"f_regex\":\"")
              .append(escapeJson(r.fRegex)).append("\",\"s_regex\":\"\",\"format\":\"{0}\",\"color\":\"")
              .append(r.color).append("\",\"scope\":\"any\",\"sensitive\":").append(r.sensitive).append("}");
        }
        sb.append("]}]}");
        return sb.toString();
    }
}
