package demo;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;

import java.nio.charset.StandardCharsets;

/**
 * Integration test: proton HaE engine via JNA.
 * Tests rule loading, scope-aware matching, and result format.
 */
public class HaEEngineTest {

    public interface ProtonHaE extends Library {
        String  ProtonHaEVersion();
        int     ProtonHaELoadRules(byte[] data, int length);
        Pointer ProtonHaEMatch(int handle, String msgType,
                               byte[] header, int headerLen,
                               byte[] body, int bodyLen,
                               byte[] firstLine, int firstLineLen);
        Pointer ProtonHaEGetRules(int handle);
        int     ProtonHaEUpdateRules(int handle, byte[] data, int length);
        void    ProtonHaEFree(int handle);
        void    ProtonHaEFreeString(Pointer s);
    }

    static ProtonHaE lib;

    static String callMatch(int handle, String type, String header, String body, String firstLine) {
        byte[] h = header.getBytes(StandardCharsets.UTF_8);
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        byte[] f = firstLine.getBytes(StandardCharsets.UTF_8);
        Pointer p = lib.ProtonHaEMatch(handle, type, h, h.length, b, b.length, f, f.length);
        String result = p.getString(0, "UTF-8");
        lib.ProtonHaEFreeString(p);
        return result;
    }

    public static void main(String[] args) {
        String soPath = args.length > 0 ? args[0] : "/tmp/libproton-hae.so";
        lib = Native.load(soPath, ProtonHaE.class);

        System.out.println("=== ProtonHaE Engine Test ===\n");
        System.out.println("Version: " + lib.ProtonHaEVersion());

        // ── Test 1: Load rules with different scopes ──
        String rules = """
            {"rules":[
              {"group":"Fingerprint","rule":[
                {"name":"Shiro","loaded":true,
                 "f_regex":"(=deleteMe|rememberMe=)","s_regex":"",
                 "format":"{0}","color":"green","scope":"any header",
                 "engine":"dfa","sensitive":true},
                {"name":"Swagger UI","loaded":true,
                 "f_regex":"(swagger-ui\\\\.html|Swagger UI)","s_regex":"",
                 "format":"{0}","color":"red","scope":"response body",
                 "engine":"dfa","sensitive":false}
              ]},
              {"group":"Info","rule":[
                {"name":"Email","loaded":true,
                 "f_regex":"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\\\.[A-Za-z]{2,5})","s_regex":"",
                 "format":"{0}","color":"yellow","scope":"response",
                 "engine":"nfa","sensitive":false},
                {"name":"Internal IP","loaded":true,
                 "f_regex":"((10\\\\.\\\\d{1,3}\\\\.\\\\d{1,3}\\\\.\\\\d{1,3})|(192\\\\.168\\\\.\\\\d{1,3}\\\\.\\\\d{1,3}))","s_regex":"",
                 "format":"{0}","color":"cyan","scope":"any",
                 "engine":"nfa","sensitive":true},
                {"name":"Disabled","loaded":false,
                 "f_regex":"(should-not-match)","s_regex":"",
                 "format":"{0}","color":"gray","scope":"any",
                 "engine":"nfa","sensitive":false}
              ]}
            ]}""";

        byte[] rulesBytes = rules.getBytes(StandardCharsets.UTF_8);
        int handle = lib.ProtonHaELoadRules(rulesBytes, rulesBytes.length);
        System.out.println("Handle: " + handle + " (>0 = success)");

        // ── Test 2: Match response with scope-aware matching ──
        String header = "Set-Cookie: rememberMe=deleteMe; Path=/\r\nContent-Type: text/html";
        String body = "<html><title>Swagger UI</title><body>Contact: admin@example.com, IP: 192.168.1.100, should-not-match</body></html>";
        String firstLine = "HTTP/1.1 200 OK";

        System.out.println("\n--- Test 2: Response Match ---");
        String result = callMatch(handle, "response", header, body, firstLine);
        System.out.println(result);

        // Verify expected matches
        assert result.contains("\"name\":\"Shiro\"") : "Should match Shiro in header";
        assert result.contains("\"name\":\"Swagger UI\"") : "Should match Swagger in body";
        assert result.contains("\"name\":\"Email\"") : "Should match Email in response";
        assert result.contains("\"name\":\"Internal IP\"") : "Should match IP in any";
        assert !result.contains("\"name\":\"Disabled\"") : "Should not match disabled rule";
        System.out.println("  ✓ All scope-based matches correct");

        // ── Test 3: Request match (Shiro should match in request header too) ──
        System.out.println("\n--- Test 3: Request Match ---");
        String reqResult = callMatch(handle, "request",
            "Cookie: rememberMe=test", "debug=true&admin=true", "GET /api HTTP/1.1");
        System.out.println(reqResult);

        // ── Test 4: No match ──
        System.out.println("\n--- Test 4: No Match ---");
        String noResult = callMatch(handle, "response",
            "Content-Type: text/plain", "nothing here", "HTTP/1.1 404 Not Found");
        System.out.println(noResult);
        assert noResult.equals("[]") : "Should return empty array";
        System.out.println("  ✓ Empty result correct");

        // ── Test 5: Performance ──
        System.out.println("\n--- Test 5: Performance ---");
        StringBuilder bigBody = new StringBuilder();
        for (int i = 0; i < 1000; i++)
            bigBody.append("Lorem ipsum dolor sit amet.\n");
        bigBody.append("admin@example.com\n192.168.1.100\n");
        String bigBodyStr = bigBody.toString();

        // Warmup
        for (int i = 0; i < 5; i++)
            callMatch(handle, "response", header, bigBodyStr, firstLine);

        long t0 = System.nanoTime();
        int runs = 20;
        for (int i = 0; i < runs; i++)
            callMatch(handle, "response", header, bigBodyStr, firstLine);
        double avg = (System.nanoTime() - t0) / 1e6 / runs;
        System.out.printf("  1000 lines sparse: %.2f ms avg\n", avg);

        // ── Test 6: GetRules ──
        System.out.println("\n--- Test 6: GetRules ---");
        Pointer rp = lib.ProtonHaEGetRules(handle);
        String rulesOut = rp.getString(0, "UTF-8");
        lib.ProtonHaEFreeString(rp);
        System.out.println("  Rules JSON length: " + rulesOut.length());
        assert rulesOut.contains("Shiro") : "Should contain Shiro rule";
        System.out.println("  ✓ Rules returned correctly");

        // ── Test 7: UpdateRules (hot reload) ──
        System.out.println("\n--- Test 7: Hot Reload ---");
        String newRules = """
            {"rules":[{"group":"New","rule":[
              {"name":"JWT","loaded":true,
               "f_regex":"(eyJ[A-Za-z0-9_-]{10,}\\\\.[A-Za-z0-9._-]{10,})","s_regex":"",
               "format":"{0}","color":"green","scope":"any",
               "engine":"nfa","sensitive":true}
            ]}]}""";
        byte[] nr = newRules.getBytes(StandardCharsets.UTF_8);
        int updated = lib.ProtonHaEUpdateRules(handle, nr, nr.length);
        System.out.println("  Updated rules: " + updated);

        String jwtResult = callMatch(handle, "response", "",
            "Token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0", "HTTP/1.1 200 OK");
        System.out.println("  JWT match: " + jwtResult);
        assert jwtResult.contains("JWT") : "Should match JWT after update";
        assert !jwtResult.contains("Shiro") : "Old rules should be gone";
        System.out.println("  ✓ Hot reload works");

        // Cleanup
        lib.ProtonHaEFree(handle);
        System.out.println("\n=== All Tests Passed ===");
    }
}
