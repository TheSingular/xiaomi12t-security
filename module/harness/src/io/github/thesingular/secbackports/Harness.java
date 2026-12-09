package io.github.thesingular.secbackports;

import java.io.ByteArrayInputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * On-device test of the MMS PDU parser fixes, without the hooking framework.
 *
 * <p>Runs with {@code app_process} in a process of its own, against the parser classes of the
 * phone's framework. It runs the checks twice: against the stock methods, which shows what the
 * installed build does with the malformed inputs, and against the guards of
 * {@link PduParserFix} and {@link PduLengthFix} wrapped around the same stock methods, which is
 * the code the hook runs.
 *
 * <p>A guard that is reached from inside the stock parser needs the hook: whole messages, and
 * everything that goes through the loop over the part headers. Those checks are run against the
 * stock parser only here, and the module runs them itself when it loads.
 */
public final class Harness {
    private static final String NEEDS_HOOK = "needs the hook";

    private Harness() { }

    public static void main(String[] args) throws Throwable {
        List<String> applied = new ArrayList<>();
        PduParserFix.Reporter reporter = (cve, detail) -> applied.add(cve + ": " + detail);
        PduParserFix fix = new PduParserFix(null, reporter);
        PduLengthFix lengthFix = new PduLengthFix(null, reporter);
        Class<?> parserClass = fix.parseContentType.getDeclaringClass();
        Constructor<?> newParser = parserClass.getConstructor(byte[].class, boolean.class);
        Method parse = parserClass.getMethod("parse");
        String[] types = fix.contentTypes();

        PduParserChecks.Parser stock = new PduParserChecks.Parser() {
            @Override
            public Object parseContentType(ByteArrayInputStream stream,
                    HashMap<Integer, Object> map) throws Throwable {
                return call(fix.parseContentType, stream, map);
            }

            @Override
            public void parseContentTypeParams(ByteArrayInputStream stream,
                    HashMap<Integer, Object> map, int length) throws Throwable {
                call(fix.parseContentTypeParams, stream, map, length);
            }

            @Override
            public Object parse(byte[] pdu) throws Throwable {
                try {
                    return parse.invoke(newParser.newInstance(pdu, false));
                } catch (InvocationTargetException e) {
                    throw e.getCause();
                }
            }
        };

        PduParserChecks.Parser guarded = new PduParserChecks.Parser() {
            @Override
            public Object parseContentType(ByteArrayInputStream stream,
                    HashMap<Integer, Object> map) throws Throwable {
                return fix.parseContentType(stream, map, a -> call(fix.parseContentType, a));
            }

            @Override
            public void parseContentTypeParams(ByteArrayInputStream stream,
                    HashMap<Integer, Object> map, int length) throws Throwable {
                fix.parseContentTypeParams(stream, map, length,
                        a -> call(fix.parseContentTypeParams, a),
                        a -> call(fix.parseContentTypeParams, a));
            }

            @Override
            public Object parse(byte[] pdu) {
                throw new UnsupportedOperationException(NEEDS_HOOK);
            }
        };

        PduLengthChecks.Parser stockLengths = new PduLengthChecks.Parser() {
            @Override
            public int skipWapValue(ByteArrayInputStream stream, int length) throws Throwable {
                return (Integer) call(lengthFix.skipWapValue, stream, length);
            }

            @Override
            public PduLengthChecks.Part partHeaders(ByteArrayInputStream stream, int length)
                    throws Throwable {
                return lengthFix.partHeaders(stream, length);
            }

            @Override
            public Object parse(byte[] pdu, boolean contentDisposition) throws Throwable {
                return lengthFix.parse(pdu, contentDisposition);
            }

            @Override
            public int guardHits() {
                return -1;
            }
        };

        // Without the hook only the guard that is called directly can be put in front of its
        // stock method. The other two act from inside the stock loop over the part headers.
        PduLengthChecks.Parser guardedLengths = new PduLengthChecks.Parser() {
            @Override
            public int skipWapValue(ByteArrayInputStream stream, int length) throws Throwable {
                return (Integer) lengthFix.skipWapValue(stream, length,
                        a -> call(lengthFix.skipWapValue, a));
            }

            @Override
            public PduLengthChecks.Part partHeaders(ByteArrayInputStream stream, int length) {
                throw new UnsupportedOperationException(NEEDS_HOOK);
            }

            @Override
            public Object parse(byte[] pdu, boolean contentDisposition) {
                throw new UnsupportedOperationException(NEEDS_HOOK);
            }

            @Override
            public int guardHits() {
                return lengthFix.hits();
            }
        };

        System.out.println("build: " + property("ro.build.version.incremental")
                + ", patch level " + property("ro.build.version.security_patch")
                + ", content type table: " + types.length + " entries");

        // CVE-2026-58865 and CVE-2026-58814.
        Map<String, String[]> rows = new LinkedHashMap<>();
        List<PduParserChecks.Outcome> stockDirect = new ArrayList<>();
        stockDirect.addAll(PduParserChecks.passThrough(stock, types));
        stockDirect.addAll(PduParserChecks.guards(stock, types, true));
        List<PduParserChecks.Outcome> guardedDirect = new ArrayList<>();
        guardedDirect.addAll(PduParserChecks.passThrough(guarded, types));
        guardedDirect.addAll(PduParserChecks.guards(guarded, types, false));
        for (PduParserChecks.Outcome o : stockDirect) rows.put(o.name, new String[] {o.detail, "-"});
        for (PduParserChecks.Outcome o : guardedDirect) {
            rows.computeIfAbsent(o.name, k -> new String[] {"-", "-"})[1] = o.detail;
        }
        for (PduParserChecks.Outcome o : PduParserChecks.fullParse(stock, types, true)) {
            rows.put(o.name, new String[] {o.detail, NEEDS_HOOK});
        }

        // CVE-2026-55265.
        List<PduParserChecks.Outcome> stockSkips = PduLengthChecks.skipPassThrough(stockLengths);
        List<PduParserChecks.Outcome> stockHeaders =
                PduLengthChecks.partHeaderPassThrough(stockLengths);
        List<PduParserChecks.Outcome> stockMessage =
                PduLengthChecks.fullParsePassThrough(stockLengths);
        List<PduParserChecks.Outcome> stockPass = new ArrayList<>(stockSkips);
        stockPass.addAll(stockHeaders);
        stockPass.addAll(stockMessage);
        List<PduParserChecks.Outcome> stockLengthRows = new ArrayList<>(stockSkips);
        stockLengthRows.addAll(PduLengthChecks.skipGuards(stockLengths, true));
        stockLengthRows.addAll(stockHeaders);
        stockLengthRows.addAll(PduLengthChecks.partHeaderGuards(stockLengths, true));
        stockLengthRows.addAll(stockMessage);
        stockLengthRows.addAll(PduLengthChecks.fullParseGuards(stockLengths, true));
        List<PduParserChecks.Outcome> guardedSkips =
                PduLengthChecks.skipPassThrough(guardedLengths);
        guardedSkips.addAll(PduLengthChecks.skipGuards(guardedLengths, false));
        for (PduParserChecks.Outcome o : stockLengthRows) {
            rows.put(o.name, new String[] {o.detail, NEEDS_HOOK});
        }
        for (PduParserChecks.Outcome o : guardedSkips) rows.get(o.name)[1] = o.detail;

        System.out.println(String.format("%-52s | %-42s | %s", "check", "stock", "with the guards"));
        for (Map.Entry<String, String[]> row : rows.entrySet()) {
            System.out.println(String.format("%-52s | %-42s | %s",
                    row.getKey(), row.getValue()[0], row.getValue()[1]));
        }
        System.out.println("guards applied " + applied.size() + " times:");
        for (String line : applied) System.out.println("  " + line);

        // The guards must pass every check they can be given here, and the stock parser must
        // read the well-formed inputs as the checks expect, or the checks themselves are wrong.
        List<PduParserChecks.Outcome> required = new ArrayList<>(guardedDirect);
        required.addAll(PduParserChecks.passThrough(stock, types));
        required.addAll(guardedSkips);
        required.addAll(stockPass);
        boolean ok = PduParserChecks.allOk(required);
        System.out.println(ok ? "RESULT: the guards pass every check"
                : "RESULT: FAILED: " + PduParserChecks.failures(required));
        System.exit(ok ? 0 : 1);
    }

    private static Object call(Method method, Object... args) throws Throwable {
        try {
            return method.invoke(null, args);
        } catch (InvocationTargetException e) {
            throw e.getCause();
        }
    }

    private static String property(String name) {
        try {
            return (String) Class.forName("android.os.SystemProperties")
                    .getMethod("get", String.class).invoke(null, name);
        } catch (Throwable t) {
            return "?";
        }
    }
}
