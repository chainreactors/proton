package demo;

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
import java.util.Arrays;

/**
 * Demo: Java calling proton WASM via Chicory (pure-Java WASM runtime).
 *
 * Validates that Go's regexp engine compiled to WASM can replace
 * HaE's Java NFA (java.util.regex) + DFA (dk.brics.automaton).
 */
public class ProtonWasmDemo {

    private final Instance instance;
    private final Memory memory;
    private final ExportFunction allocFn;
    private final ExportFunction freeFn;
    private final ExportFunction loadRulesFn;
    private final ExportFunction matchFn;
    private final ExportFunction resultLenFn;
    private final ExportFunction getResultFn;

    public ProtonWasmDemo(String wasmPath) {
        WasmModule module = Parser.parse(new File(wasmPath));

        WasiPreview1 wasi = WasiPreview1.builder()
                .withOptions(WasiOptions.builder().build())
                .build();

        ImportValues imports = ImportValues.builder()
                .withFunctions(Arrays.asList(wasi.toHostFunctions()))
                .build();

        // Build without auto-start, then manually call _start.
        // Go's main() returns normally (reactor mode), but the runtime
        // calls proc_exit(0) which throws WasiExitException.
        Instance inst;
        try {
            inst = Instance.builder(module)
                    .withImportValues(imports)
                    .build();
        } catch (WasiExitException e) {
            if (e.exitCode() != 0) throw new RuntimeException("WASM init failed: exit " + e.exitCode());
            // Unreachable in normal flow — _start succeeded but called proc_exit(0).
            // We need the instance reference, so we build without start and call it manually.
            inst = null;
        }

        // If the above throws, fall back to no-auto-start mode
        if (inst == null) {
            inst = Instance.builder(module)
                    .withImportValues(imports)
                    .withStart(false)
                    .build();
            try {
                inst.export("_start").apply();
            } catch (WasiExitException e) {
                if (e.exitCode() != 0) throw new RuntimeException("WASM init failed: exit " + e.exitCode());
            }
        }

        instance = inst;

        memory = instance.memory();
        allocFn = instance.export("alloc");
        freeFn = instance.export("free");
        loadRulesFn = instance.export("load_rules");
        matchFn = instance.export("match");
        resultLenFn = instance.export("result_len");
        getResultFn = instance.export("get_result");

        System.out.println("[OK] WASM module loaded, all exports bound");
    }

    private long[] writeBytes(byte[] bytes) {
        long[] ptrResult = allocFn.apply((long) bytes.length);
        int ptr = (int) ptrResult[0];
        memory.write(ptr, bytes);
        return new long[]{ptr, bytes.length};
    }

    private String readResult() {
        int len = (int) resultLenFn.apply()[0];
        int ptr = (int) getResultFn.apply()[0];
        if (ptr == 0 || len == 0) return "[]";
        byte[] bytes = memory.readBytes(ptr, len);
        return new String(bytes, StandardCharsets.UTF_8);
    }

    public String loadRules(String rulesJson) {
        byte[] data = rulesJson.getBytes(StandardCharsets.UTF_8);
        long[] mem = writeBytes(data);
        loadRulesFn.apply(mem[0], mem[1]);
        return readResult();
    }

    public String match(String content) {
        byte[] data = content.getBytes(StandardCharsets.UTF_8);
        long[] mem = writeBytes(data);
        matchFn.apply(mem[0], mem[1]);
        return readResult();
    }

    // ─────────────────────────────────────────────

    public static void main(String[] args) {
        String wasmPath = args.length > 0 ? args[0] : "proton-demo.wasm";
        System.out.println("=== Proton WASM Demo ===");
        System.out.println("Loading: " + wasmPath + "\n");

        ProtonWasmDemo engine = new ProtonWasmDemo(wasmPath);

        // ── Test 1: Load HaE rules (JSON format) ──
        String rules = """
            {"rules":[
              {"group":"Fingerprint","rule":[
                {"name":"Shiro","loaded":true,
                 "f_regex":"(=deleteMe|rememberMe=)","s_regex":"",
                 "format":"{0}","color":"green","scope":"any header","sensitive":true},
                {"name":"JSON Web Token","loaded":true,
                 "f_regex":"(eyJ[A-Za-z0-9_-]{10,}\\\\.[A-Za-z0-9._-]{10,})","s_regex":"",
                 "format":"{0}","color":"green","scope":"any","sensitive":true},
                {"name":"Swagger UI","loaded":true,
                 "f_regex":"(swagger-ui\\\\.html|Swagger UI|swaggerUi)","s_regex":"",
                 "format":"{0}","color":"red","scope":"response body","sensitive":false}
              ]},
              {"group":"Basic Info","rule":[
                {"name":"Email","loaded":true,
                 "f_regex":"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\\\.[A-Za-z]{2,5})","s_regex":"",
                 "format":"{0}","color":"yellow","scope":"response","sensitive":false},
                {"name":"Internal IP","loaded":true,
                 "f_regex":"((10\\\\.\\\\d{1,3}\\\\.\\\\d{1,3}\\\\.\\\\d{1,3})|(192\\\\.168\\\\.\\\\d{1,3}\\\\.\\\\d{1,3}))","s_regex":"",
                 "format":"{0}","color":"cyan","scope":"response","sensitive":true},
                {"name":"Disabled","loaded":false,
                 "f_regex":"(disabled-pattern)","s_regex":"",
                 "format":"{0}","color":"gray","scope":"any","sensitive":false}
              ]}
            ]}""";

        System.out.println("--- Test 1: Load Rules ---");
        System.out.println(engine.loadRules(rules));

        // ── Test 2: Match HTTP response ──
        String httpResp = """
            HTTP/1.1 200 OK\r
            Set-Cookie: rememberMe=deleteMe; Path=/\r
            Content-Type: text/html\r
            \r
            <html><head><title>Swagger UI</title></head>
            <body>
            Contact: admin@example.com and test@company.org
            Server: 192.168.1.100
            API: 10.0.1.50
            Token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0
            disabled-pattern should not appear
            </body></html>""";

        System.out.println("\n--- Test 2: Match HTTP Response ---");
        String result = engine.match(httpResp);
        System.out.println(result);

        // ── Test 3: No matches ──
        System.out.println("\n--- Test 3: No Match ---");
        System.out.println(engine.match("nothing interesting here"));

        // ── Test 4: Performance (realistic HTTP response size) ──
        System.out.println("\n--- Test 4: Performance ---");
        StringBuilder big = new StringBuilder();
        for (int i = 0; i < 100; i++) {
            big.append("user").append(i).append("@test.com 192.168.1.").append(i % 256).append("\n");
        }

        long t0 = System.nanoTime();
        String perfResult = engine.match(big.toString());
        double elapsed = (System.nanoTime() - t0) / 1_000_000.0;
        System.out.printf("100 lines (%d bytes): %.2f ms%n", big.length(), elapsed);

        // Count matched rules
        int count = 0;
        int idx = 0;
        while ((idx = perfResult.indexOf("\"name\"", idx + 1)) != -1) count++;
        System.out.println("Rules matched: " + count);

        System.out.println("\n=== Demo Complete ===");
    }
}
