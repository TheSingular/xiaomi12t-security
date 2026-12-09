package io.github.thesingular.secbackports;

import java.io.ByteArrayInputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;

/**
 * Checks for the MMS PDU parser fixes. The module runs them against the hooked parser when it
 * loads, and the test harness runs them against the stock parser and against the guards.
 *
 * <p>The inputs of the full-parse checks are the ones of the regression tests that ship with
 * the AOSP fixes ({@code tests/TelephonyCommonTests/.../PduParserTest.java} in
 * platform/frameworks/base, Apache License 2.0), plus one variant marked as such. They are
 * malformed messages of a few octets that make an unfixed parser throw; none of them does
 * anything beyond that.
 */
final class PduParserChecks {
    /** WSP parameter tokens as the parser's map uses them. */
    private static final int P_CHARSET = 129;
    private static final int P_NAME = 151;
    /** IANA MIBenum of UTF-8, which the short-integer 0xEA encodes. */
    private static final int UTF_8 = 106;

    /** How the checks reach the parser under test. */
    interface Parser {
        Object parseContentType(ByteArrayInputStream stream, HashMap<Integer, Object> map)
                throws Throwable;

        void parseContentTypeParams(ByteArrayInputStream stream, HashMap<Integer, Object> map,
                int length) throws Throwable;

        /** Parses a whole PDU the way {@code new PduParser(pdu, false).parse()} does. */
        Object parse(byte[] pdu) throws Throwable;
    }

    static final class Outcome {
        final String name;
        final boolean ok;
        /** "ok", or what went wrong. */
        final String detail;

        Outcome(String name, boolean ok, String detail) {
            this.name = name;
            this.ok = ok;
            this.detail = detail;
        }
    }

    private interface Body {
        /** Returns null if the check holds, otherwise what was wrong. */
        String run() throws Throwable;
    }

    private PduParserChecks() { }

    /** Well-formed input must come out exactly as the stock parser produces it. */
    static List<Outcome> passThrough(Parser parser, String[] types) {
        List<Outcome> out = new ArrayList<>();
        out.add(check("well-known type", () -> {
            if (types.length <= 0x23) return "content type table has only " + types.length;
            ByteArrayInputStream in = octets(0xA3);
            Object type = parser.parseContentType(in, new HashMap<>());
            return expectType(type, types[0x23], in, 0);
        }));
        out.add(check("text type", () -> {
            ByteArrayInputStream in = octets('t', 'e', 'x', 't', '/', 'p', 'l', 'a', 'i', 'n', 0);
            Object type = parser.parseContentType(in, new HashMap<>());
            return expectType(type, "text/plain", in, 0);
        }));
        out.add(check("type with charset parameter", () -> {
            ByteArrayInputStream in = octets(0x03, 0x83, 0x81, 0xEA);
            HashMap<Integer, Object> map = new HashMap<>();
            Object type = parser.parseContentType(in, map);
            String wrong = expectType(type, types[3], in, 0);
            if (wrong != null) return wrong;
            return Integer.valueOf(UTF_8).equals(map.get(P_CHARSET))
                    ? null : "charset is " + map.get(P_CHARSET);
        }));
        out.add(check("type with name parameter", () -> {
            ByteArrayInputStream in = octets(0x04, 0x83, 0x85, 'a', 0);
            HashMap<Integer, Object> map = new HashMap<>();
            Object type = parser.parseContentType(in, map);
            String wrong = expectType(type, types[3], in, 0);
            if (wrong != null) return wrong;
            return isText(map.get(P_NAME), "a") ? null : "name was not stored";
        }));
        return out;
    }

    /**
     * The malformed inputs of the two fixes, at the level of the two guarded methods.
     *
     * <p>The negative-length check makes an unfixed parser try a very large allocation. Unless
     * {@code alwaysRunAllocationCase} is set, it is only run when the first index check held,
     * which shows that the guard of the same method is in effect.
     */
    static List<Outcome> guards(Parser parser, String[] types, boolean alwaysRunAllocationCase) {
        List<Outcome> out = new ArrayList<>();
        boolean tableHasGap = types.length <= 0x7F;
        Outcome index = check("CVE-2026-58865 index outside the table", () -> {
            if (!tableHasGap) return null; // every short-integer is a valid index here
            ByteArrayInputStream in = octets(0x80 | types.length);
            return expectType(parser.parseContentType(in, new HashMap<>()), types[0], in, 0);
        });
        out.add(index);
        out.add(check("CVE-2026-58865 type at the end of the data", () -> {
            if (!tableHasGap) return null;
            ByteArrayInputStream in = octets();
            return expectType(parser.parseContentType(in, new HashMap<>()), types[0], in, 0);
        }));
        if (index.ok || alwaysRunAllocationCase) {
            out.add(check("CVE-2026-58814 negative value length", () -> {
                // Length quote, then the uintvar of Integer.MIN_VALUE, then one more octet.
                ByteArrayInputStream in = octets(0x1F, 0x88, 0x80, 0x80, 0x80, 0x00, 0x83);
                return expectType(parser.parseContentType(in, new HashMap<>()), types[0], in, 1);
            }));
        } else {
            out.add(new Outcome("CVE-2026-58814 negative value length", false,
                    "not run: the index guard of the same method is not in effect"));
        }
        out.add(check("CVE-2026-58865 type parameter without a map", () -> {
            ByteArrayInputStream in = octets(0x83, 0x80);
            parser.parseContentTypeParams(in, null, 2);
            return in.available() == 0 ? null : in.available() + " octets left";
        }));
        out.add(check("CVE-2026-58865 empty charset", () -> {
            ByteArrayInputStream in = octets(0x81, 0x00);
            HashMap<Integer, Object> map = new HashMap<>();
            parser.parseContentTypeParams(in, map, 2);
            if (map.containsKey(P_CHARSET)) return "a charset was stored";
            return in.available() == 0 ? null : in.available() + " octets left";
        }));
        out.add(check("CVE-2026-58865 empty charset, then a name", () -> {
            ByteArrayInputStream in = octets(0x81, 0x00, 0x85, 'a', 0);
            HashMap<Integer, Object> map = new HashMap<>();
            parser.parseContentTypeParams(in, map, 5);
            if (map.containsKey(P_CHARSET)) return "a charset was stored";
            if (!isText(map.get(P_NAME), "a")) return "the name after it was not parsed";
            return in.available() == 0 ? null : in.available() + " octets left";
        }));
        out.add(check("CVE-2026-58865 empty charset without a map", () -> {
            ByteArrayInputStream in = octets(0x81, 0x00);
            parser.parseContentTypeParams(in, null, 2);
            return in.available() == 0 ? null : in.available() + " octets left";
        }));
        return out;
    }

    /**
     * Whole messages through the public entry point, as the AOSP regression tests do it. A
     * check holds when parsing ends without throwing; the result may be a PDU or null.
     *
     * <p>The negative-length message makes an unfixed parser try a very large allocation.
     * Unless {@code alwaysRunAllocationCase} is set, it is only run when the invalid-index
     * message parsed cleanly: both reach the guarded method through the same stock caller, so
     * the first one shows that this path goes through the guard.
     *
     * @param olderCase also run the regression test of an older fix that shares the AOSP test
     *     file; it too makes an unfixed parser try a very large allocation
     */
    static List<Outcome> fullParse(Parser parser, String[] types, boolean alwaysRunAllocationCase,
            boolean olderCase) {
        int outside = 0x80 | Math.min(types.length, 0x7F);
        List<Outcome> out = new ArrayList<>();
        Outcome index = check("full parse: invalid content type index", () -> {
            parser.parse(message(0x84, outside));
            return null;
        });
        out.add(index);
        out.add(check("full parse: element descriptor after the content type", () -> {
            // The AOSP test message. The parser stops reading headers at the content type,
            // so the element descriptor behind it is not reached this way.
            parser.parse(message(0x84, 0xA3, 0xB2, 0x03, 0xA3, 0x83, 0x80));
            return null;
        }));
        out.add(check("full parse: element descriptor before the content type", () -> {
            // Not from AOSP: the same header placed where the parser does read it. 0xB2 is
            // the header that passes no map; its value carries a type parameter.
            parser.parse(message(0xB2, 0x03, 0xA3, 0x83, 0x80, 0x84, 0xA3));
            return null;
        }));
        out.add(check("full parse: empty charset", () -> {
            parser.parse(message(0x84, 0x03, 0xA3, 0x81, 0x00));
            return null;
        }));
        if (index.ok || alwaysRunAllocationCase) {
            out.add(check("full parse: negative value length", () -> {
                parser.parse(bytes(0x84, 0x1F, 0x88, 0x80, 0x80, 0x80, 0x00, 0x83));
                return null;
            }));
        } else {
            out.add(new Outcome("full parse: negative value length", false,
                    "not run: the parser does not reach the guard from its own code"));
        }
        if (olderCase) {
            out.add(check("full parse: huge part header length (older fix)", () -> {
                Object pdu = parser.parse(message(0x84, 0xA3,
                        0x01, // one part
                        0x87, 0xFF, 0xFF, 0xFF, 0x7F, // part header length 0x7FFFFFFF
                        0x00, // part data length
                        0x83)); // part content type
                return pdu == null ? null : "a PDU was returned";
            }));
        }
        return out;
    }

    static boolean allOk(List<Outcome> outcomes) {
        for (Outcome outcome : outcomes) {
            if (!outcome.ok) return false;
        }
        return true;
    }

    /** The names of the failed checks with their details, for a log line. */
    static String failures(List<Outcome> outcomes) {
        StringBuilder text = new StringBuilder();
        for (Outcome outcome : outcomes) {
            if (outcome.ok) continue;
            if (text.length() > 0) text.append("; ");
            text.append(outcome.name).append(" (").append(outcome.detail).append(')');
        }
        return text.toString();
    }

    /** The common start of the test messages: a Send-Req with the mandatory headers. */
    private static byte[] message(int... rest) {
        int[] head = {
            0x8C, 0x80, // Message-Type: Send-Req
            0x98, '1', '2', '3', 0x00, // Transaction-ID: "123"
            0x8D, 0x90, // MMS-Version: 1.0
            0x89, 0x01, 0x81, // From: insert-address-token
        };
        int[] all = Arrays.copyOf(head, head.length + rest.length);
        System.arraycopy(rest, 0, all, head.length, rest.length);
        return bytes(all);
    }

    private static byte[] bytes(int... octets) {
        byte[] data = new byte[octets.length];
        for (int i = 0; i < octets.length; i++) data[i] = (byte) octets[i];
        return data;
    }

    private static ByteArrayInputStream octets(int... octets) {
        return new ByteArrayInputStream(bytes(octets));
    }

    private static String expectType(Object actual, String expected, ByteArrayInputStream in,
            int octetsLeft) {
        if (!isText(actual, expected)) {
            return "type is " + (actual instanceof byte[] ? new String((byte[]) actual) : actual)
                    + ", expected " + expected;
        }
        return in.available() == octetsLeft ? null
                : in.available() + " octets left, expected " + octetsLeft;
    }

    private static boolean isText(Object value, String expected) {
        return value instanceof byte[] && Arrays.equals((byte[]) value, expected.getBytes());
    }

    private static Outcome check(String name, Body body) {
        try {
            String wrong = body.run();
            return new Outcome(name, wrong == null, wrong == null ? "ok" : wrong);
        } catch (Throwable t) {
            return new Outcome(name, false, "threw " + t.getClass().getName());
        }
    }
}
