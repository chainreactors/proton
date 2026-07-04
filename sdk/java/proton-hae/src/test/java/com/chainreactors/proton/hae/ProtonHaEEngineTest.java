package com.chainreactors.proton.hae;

import com.chainreactors.proton.hae.model.MatchResult;
import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import java.io.File;
import java.util.List;
import java.util.stream.Collectors;

import static org.junit.Assert.*;

public class ProtonHaEEngineTest {

    private static final String RULES = "{\"rules\":[" +
            "{\"group\":\"Fingerprint\",\"rule\":[" +
            "{\"name\":\"Shiro\",\"loaded\":true," +
            "\"f_regex\":\"(=deleteMe|rememberMe=)\",\"s_regex\":\"\"," +
            "\"format\":\"{0}\",\"color\":\"green\",\"scope\":\"any header\"," +
            "\"engine\":\"dfa\",\"sensitive\":true}," +
            "{\"name\":\"Swagger UI\",\"loaded\":true," +
            "\"f_regex\":\"(swagger-ui\\\\.html|Swagger UI)\",\"s_regex\":\"\"," +
            "\"format\":\"{0}\",\"color\":\"red\",\"scope\":\"response body\"," +
            "\"engine\":\"dfa\",\"sensitive\":false}" +
            "]}," +
            "{\"group\":\"Info\",\"rule\":[" +
            "{\"name\":\"Email\",\"loaded\":true," +
            "\"f_regex\":\"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\\\.[A-Za-z]{2,5})\",\"s_regex\":\"\"," +
            "\"format\":\"{0}\",\"color\":\"yellow\",\"scope\":\"response\"," +
            "\"engine\":\"nfa\",\"sensitive\":false}," +
            "{\"name\":\"Internal IP\",\"loaded\":true," +
            "\"f_regex\":\"((10\\\\.\\\\d{1,3}\\\\.\\\\d{1,3}\\\\.\\\\d{1,3})|(192\\\\.168\\\\.\\\\d{1,3}\\\\.\\\\d{1,3}))\",\"s_regex\":\"\"," +
            "\"format\":\"{0}\",\"color\":\"cyan\",\"scope\":\"any\"," +
            "\"engine\":\"nfa\",\"sensitive\":true}," +
            "{\"name\":\"Disabled\",\"loaded\":false," +
            "\"f_regex\":\"(should-not-match)\",\"s_regex\":\"\"," +
            "\"format\":\"{0}\",\"color\":\"gray\",\"scope\":\"any\"," +
            "\"engine\":\"nfa\",\"sensitive\":false}" +
            "]}" +
            "]}";

    private ProtonHaEEngine engine;

    @Before
    public void setUp() {
        String soPath = System.getProperty("proton.hae.library.path", "/tmp/libproton-hae.so");
        Assume.assumeTrue("native library not found: " + soPath, new File(soPath).exists());
        engine = new ProtonHaEEngine(soPath);
    }

    @After
    public void tearDown() {
        if (engine != null) engine.close();
    }

    @Test
    public void testVersion() {
        String v = engine.version();
        assertNotNull(v);
        assertFalse(v.isEmpty());
    }

    @Test
    public void testLoadRules() {
        engine.loadRules(RULES);
        assertTrue(engine.isLoaded());
    }

    @Test
    public void testResponseMatch() {
        engine.loadRules(RULES);

        String header = "Set-Cookie: rememberMe=deleteMe; Path=/\r\nContent-Type: text/html";
        String body = "<html><title>Swagger UI</title><body>Contact: admin@example.com, IP: 192.168.1.100, should-not-match</body></html>";
        String firstLine = "HTTP/1.1 200 OK";

        List<MatchResult> results = engine.match("response", header, body, firstLine);
        List<String> names = results.stream().map(MatchResult::getName).collect(Collectors.toList());

        assertTrue("should match Shiro", names.contains("Shiro"));
        assertTrue("should match Swagger UI", names.contains("Swagger UI"));
        assertTrue("should match Email", names.contains("Email"));
        assertTrue("should match Internal IP", names.contains("Internal IP"));
        assertFalse("should not match Disabled", names.contains("Disabled"));
    }

    @Test
    public void testRequestMatch() {
        engine.loadRules(RULES);

        List<MatchResult> results = engine.match("request",
                "Cookie: rememberMe=test", "debug=true&admin=true", "GET /api HTTP/1.1");

        List<String> names = results.stream().map(MatchResult::getName).collect(Collectors.toList());
        assertTrue("Shiro should match in request header", names.contains("Shiro"));
    }

    @Test
    public void testNoMatch() {
        engine.loadRules(RULES);

        List<MatchResult> results = engine.match("response",
                "Content-Type: text/plain", "nothing here", "HTTP/1.1 404 Not Found");

        assertTrue("should return empty", results.isEmpty());
    }

    @Test
    public void testIsLoaded() {
        assertFalse(engine.isLoaded());
        engine.loadRules(RULES);
        assertTrue(engine.isLoaded());
    }

    @Test
    public void testHotReload() {
        engine.loadRules(RULES);

        String newRules = "{\"rules\":[{\"group\":\"New\",\"rule\":[" +
                "{\"name\":\"JWT\",\"loaded\":true," +
                "\"f_regex\":\"(eyJ[A-Za-z0-9_-]{10,}\\\\.[A-Za-z0-9._-]{10,})\",\"s_regex\":\"\"," +
                "\"format\":\"{0}\",\"color\":\"green\",\"scope\":\"any\"," +
                "\"engine\":\"nfa\",\"sensitive\":true}" +
                "]}]}";

        int count = engine.updateRules(newRules);
        assertTrue("should have updated rules", count > 0);

        List<MatchResult> results = engine.match("response", "",
                "Token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0", "HTTP/1.1 200 OK");

        List<String> names = results.stream().map(MatchResult::getName).collect(Collectors.toList());
        assertTrue("should match JWT", names.contains("JWT"));
        assertFalse("old rules should be gone", names.contains("Shiro"));
    }

    @Test
    public void testMatchResultFields() {
        engine.loadRules(RULES);

        List<MatchResult> results = engine.match("response",
                "Set-Cookie: rememberMe=deleteMe", "", "HTTP/1.1 200 OK");

        MatchResult shiro = results.stream()
                .filter(r -> "Shiro".equals(r.getName()))
                .findFirst().orElse(null);

        assertNotNull("Shiro result should exist", shiro);
        assertEquals("green", shiro.getColor());
        assertFalse("should have data", shiro.getData().isEmpty());
        assertTrue("count should be positive", shiro.getCount() > 0);
    }

    @Test
    public void testCloseIdempotent() {
        engine.loadRules(RULES);
        engine.close();
        engine.close();
        assertFalse(engine.isLoaded());
    }

    @Test
    public void testMatchAfterClose() {
        engine.loadRules(RULES);
        engine.close();
        String json = engine.matchJson("response", "", "", "");
        assertEquals("[]", json);
    }

    @Test
    public void testPerformance() {
        engine.loadRules(RULES);

        String header = "Set-Cookie: rememberMe=deleteMe; Path=/\r\nContent-Type: text/html";
        StringBuilder bigBody = new StringBuilder();
        for (int i = 0; i < 1000; i++) {
            bigBody.append("Lorem ipsum dolor sit amet.\n");
        }
        bigBody.append("admin@example.com\n192.168.1.100\n");
        String body = bigBody.toString();
        String firstLine = "HTTP/1.1 200 OK";

        // warmup
        for (int i = 0; i < 5; i++) {
            engine.match("response", header, body, firstLine);
        }

        long t0 = System.nanoTime();
        int runs = 20;
        for (int i = 0; i < runs; i++) {
            engine.match("response", header, body, firstLine);
        }
        double avgMs = (System.nanoTime() - t0) / 1e6 / runs;
        System.out.printf("  1000 lines sparse: %.2f ms avg%n", avgMs);
        assertTrue("should be under 50ms", avgMs < 50);
    }
}
