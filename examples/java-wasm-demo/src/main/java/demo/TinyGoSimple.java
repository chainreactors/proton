package demo;

import com.dylibso.chicory.experimental.aot.AotMachine;
import com.dylibso.chicory.runtime.*;
import com.dylibso.chicory.wasi.*;
import com.dylibso.chicory.wasm.Parser;
import com.dylibso.chicory.wasm.WasmModule;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Minimal TinyGo WASM test: regexp only, no json.
 */
public class TinyGoSimple {

    static final String[] PATTERNS = {
        "(=deleteMe|rememberMe=)",
        "(eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9._-]{10,})",
        "(?i)(swagger-ui\\.html|Swagger UI)",
        "(?i)([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,5})",
        "((10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})|(192\\.168\\.\\d{1,3}\\.\\d{1,3}))",
    };

    static String buildSparseData(int lines) {
        StringBuilder sb = new StringBuilder();
        sb.append("rememberMe=deleteMe\n");
        sb.append("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0\n");
        sb.append("admin@example.com\n");
        sb.append("server: 192.168.1.100\n");
        for (int i = 4; i < lines; i++)
            sb.append("Lorem ipsum dolor sit amet consectetur adipiscing elit.\n");
        return sb.toString();
    }

    public static void main(String[] args) {
        String wasmPath = args.length > 0 ? args[0] : "/tmp/libproton-simple.wasm";

        System.out.println("=== TinyGo Simple WASM (regexp only, " + new File(wasmPath).length()/1024 + "KB) ===\n");

        WasmModule module = Parser.parse(new File(wasmPath));
        WasiPreview1 wasi = WasiPreview1.builder().withOptions(WasiOptions.builder().build()).build();
        Instance inst = Instance.builder(module)
            .withImportValues(ImportValues.builder().withFunctions(Arrays.asList(wasi.toHostFunctions())).build())
            .withStart(false)
            .withMachineFactory(AotMachine::new)
            .build();
        try { inst.export("_initialize").apply(); } catch (Exception e) { /* ok */ }

        Memory memory = inst.memory();
        ExportFunction allocFn = inst.export("simple_alloc");
        ExportFunction addPatternFn = inst.export("simple_add_pattern");
        ExportFunction matchFn = inst.export("simple_match");

        // Load patterns
        for (String p : PATTERNS) {
            byte[] d = p.getBytes(StandardCharsets.UTF_8);
            int ptr = (int) allocFn.apply((long) d.length)[0];
            memory.write(ptr, d);
            int count = (int) addPatternFn.apply((long) ptr, (long) d.length)[0];
            System.out.println("  Added pattern, total: " + count);
        }

        // Test match
        String content = buildSparseData(100);
        byte[] cd = content.getBytes(StandardCharsets.UTF_8);
        int cptr = (int) allocFn.apply((long) cd.length)[0];
        memory.write(cptr, cd);
        int outLenPtr = (int) allocFn.apply(4L)[0];
        int resultPtr = (int) matchFn.apply((long) cptr, (long) cd.length, (long) outLenPtr)[0];
        int resultLen = memory.readInt(outLenPtr);
        String result = new String(memory.readBytes(resultPtr, resultLen), StandardCharsets.UTF_8);
        System.out.println("\n  Match result:\n" + result);

        // Benchmark: Java vs TinyGo WASM
        List<Pattern> javaPatterns = new ArrayList<>();
        for (String p : PATTERNS) javaPatterns.add(Pattern.compile(p));

        System.out.printf("  %-14s %10s %10s │ %8s%n", "Data", "Java", "TinyGo", "Ratio");
        System.out.println("  " + "─".repeat(48));

        for (int lines : new int[]{100, 1000, 10000}) {
            String data = buildSparseData(lines);

            // Java warmup + bench
            for (int i = 0; i < 3; i++) { for (Pattern p : javaPatterns) { Matcher m = p.matcher(data); while (m.find()); } }
            long t0 = System.nanoTime();
            for (int run = 0; run < 10; run++) { for (Pattern p : javaPatterns) { Matcher m = p.matcher(data); while (m.find()); } }
            long javaNs = (System.nanoTime() - t0) / 10;

            // WASM warmup + bench
            byte[] dd = data.getBytes(StandardCharsets.UTF_8);
            for (int i = 0; i < 3; i++) {
                int p = (int) allocFn.apply((long) dd.length)[0]; memory.write(p, dd);
                int ol = (int) allocFn.apply(4L)[0];
                matchFn.apply((long) p, (long) dd.length, (long) ol);
            }
            t0 = System.nanoTime();
            for (int run = 0; run < 10; run++) {
                int p = (int) allocFn.apply((long) dd.length)[0]; memory.write(p, dd);
                int ol = (int) allocFn.apply(4L)[0];
                matchFn.apply((long) p, (long) dd.length, (long) ol);
            }
            long wasmNs = (System.nanoTime() - t0) / 10;

            System.out.printf("  %-14s %8.2f ms %8.2f ms │ %7.1fx%n",
                lines + "L/" + data.length()/1024 + "KB",
                javaNs/1e6, wasmNs/1e6, wasmNs/(double)javaNs);
        }
        System.out.println("\n  Done.");
    }
}
