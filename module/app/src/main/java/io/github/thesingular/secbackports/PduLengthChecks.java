package io.github.thesingular.secbackports;

import static io.github.thesingular.secbackports.PduParserChecks.check;
import static io.github.thesingular.secbackports.PduParserChecks.isText;
import static io.github.thesingular.secbackports.PduParserChecks.message;
import static io.github.thesingular.secbackports.PduParserChecks.octets;

import io.github.thesingular.secbackports.PduParserChecks.Outcome;

import java.io.ByteArrayInputStream;
import java.util.ArrayList;
import java.util.List;

/**
 * Checks for {@link PduLengthFix}. The module runs them against the hooked parser when it loads,
 * and the test harness runs them against the stock parser.
 *
 * <p>One input is the regression test that ships with the AOSP fix
 * ({@code testParse_malformedHugeHeaderLength_doesNotOOM} in
 * {@code tests/TelephonyCommonTests/.../PduParserTest.java} in platform/frameworks/base, Apache
 * License 2.0). The others are variants written for this module: the same kind of message with
 * a length that is only a few octets too large, and the content disposition header, for which
 * AOSP has no test. They are malformed messages of a few octets; none of them does anything
 * beyond making an unfixed parser allocate a buffer that is too large.
 *
 * <p>The checks with a huge length make an unfixed parser try to allocate about 2 GiB. Each of
 * them has a harmless twin with a small length that takes the same path and shows whether the
 * guard is in effect on it. Unless {@code alwaysRunAllocationCases} is set, the huge one is only
 * run after its twin has passed.
 */
final class PduLengthChecks {
    /** Part header and parameter tokens of the WSP encoding, as octets. */
    private static final int CONTENT_LOCATION = 0x8E;
    private static final int CONTENT_DISPOSITION = 0xAE;
    private static final int ATTACHMENT = 0x81;
    private static final int FILENAME = 0x98;
    /** Value-length quote, as it precedes a length that needs more than one octet. */
    private static final int LENGTH_QUOTE = 0x1F;
    /** A header token the parser does not know, so it skips the rest of the header block. */
    private static final int UNKNOWN_HEADER = 0x01;
    private static final int LARGEST_LENGTH = 0x7FFFFFFF;

    /** How the checks reach the parser under test. */
    interface Parser {
        int skipWapValue(ByteArrayInputStream stream, int length) throws Throwable;

        /** Parses a block of part headers in a parser that reads content dispositions. */
        Part partHeaders(ByteArrayInputStream stream, int length) throws Throwable;

        /** Parses a whole PDU the way {@code new PduParser(pdu, flag).parse()} does. */
        Object parse(byte[] pdu, boolean contentDisposition) throws Throwable;

        /** How often a guard has stepped in so far, or -1 if this parser has no guards. */
        int guardHits();
    }

    /** What {@code parsePartHeaders} made of a header block. */
    static final class Part {
        boolean valid;
        byte[] location;
        byte[] filename;
        byte[] disposition;
    }

    private PduLengthChecks() { }

    /** {@code skipWapValue} with lengths inside the data: the stock result must come out. */
    static List<Outcome> skipPassThrough(Parser parser) {
        List<Outcome> out = new ArrayList<>();
        out.add(check("skip inside the data", () -> {
            ByteArrayInputStream in = octets(1, 2, 3);
            return expectSkip(parser.skipWapValue(in, 2), 2, in, 1);
        }));
        out.add(check("skip to the end of the data", () -> {
            ByteArrayInputStream in = octets(1, 2, 3);
            return expectSkip(parser.skipWapValue(in, 3), 3, in, 0);
        }));
        return out;
    }

    /** {@code skipWapValue} with lengths the fixed code rejects. */
    static List<Outcome> skipGuards(Parser parser, boolean alwaysRunAllocationCases) {
        List<Outcome> out = new ArrayList<>();
        Outcome beyond = check("CVE-2026-55265 skip length beyond the data", () -> {
            // The stock code reads the three octets before it notices; the fixed code does not.
            ByteArrayInputStream in = octets(1, 2, 3);
            return expectSkip(parser.skipWapValue(in, 4), -1, in, 3);
        });
        out.add(beyond);
        Outcome negative = check("CVE-2026-55265 negative skip length", () -> {
            ByteArrayInputStream in = octets(1);
            return expectSkip(parser.skipWapValue(in, -1), -1, in, 1);
        });
        out.add(negative);
        out.add(gated("CVE-2026-55265 huge skip length",
                (beyond.ok && negative.ok) || alwaysRunAllocationCases, () -> {
                    ByteArrayInputStream in = octets();
                    return expectSkip(parser.skipWapValue(in, LARGEST_LENGTH - 2), -1, in, 0);
                }));
        return out;
    }

    /** Well-formed blocks of part headers: the stock result must come out. */
    static List<Outcome> partHeaderPassThrough(Parser parser) {
        List<Outcome> out = new ArrayList<>();
        out.add(check("part headers: content location", () -> {
            ByteArrayInputStream in = octets(CONTENT_LOCATION, 'a', 0);
            Part part = parser.partHeaders(in, 3);
            if (!part.valid) return "reported as invalid";
            if (!isText(part.location, "a")) return "the content location was not stored";
            return left(in, 0);
        }));
        out.add(check("part headers: disposition with a file name", () -> {
            ByteArrayInputStream in =
                    octets(CONTENT_DISPOSITION, 0x04, ATTACHMENT, FILENAME, 'f', 0);
            Part part = parser.partHeaders(in, 6);
            if (!part.valid) return "reported as invalid";
            if (!isText(part.disposition, "attachment")) return "the disposition was not stored";
            if (!isText(part.filename, "f")) return "the file name was not stored";
            return left(in, 0);
        }));
        out.add(check("part headers: unknown header, rest skipped", () -> {
            ByteArrayInputStream in = octets(UNKNOWN_HEADER, 2, 3);
            Part part = parser.partHeaders(in, 3);
            if (!part.valid) return "reported as invalid";
            return left(in, 0);
        }));
        return out;
    }

    /** Blocks of part headers with lengths the fixed code rejects. */
    static List<Outcome> partHeaderGuards(Parser parser, boolean alwaysRunAllocationCases) {
        List<Outcome> out = new ArrayList<>();
        Outcome headerLength = check("CVE-2026-55265 part header length beyond the data", () -> {
            // An unknown header makes the parser skip the rest of the block: eight octets
            // according to the length, two according to the data.
            ByteArrayInputStream in = octets(UNKNOWN_HEADER, 0xAA, 0xBB);
            Part part = parser.partHeaders(in, 9);
            if (part.valid) return "reported as valid";
            return left(in, 2);
        });
        out.add(headerLength);
        out.add(gated("CVE-2026-55265 huge part header length",
                headerLength.ok || alwaysRunAllocationCases, () -> {
                    Part part = parser.partHeaders(octets(), LARGEST_LENGTH - 1);
                    return part.valid ? "reported as valid" : null;
                }));

        Outcome disposition = check("CVE-2026-55265 disposition length beyond the data", () -> {
            // The value is said to be five octets long; one is left.
            Part part = parser.partHeaders(octets(CONTENT_DISPOSITION, 0x05, ATTACHMENT), 3);
            return part.valid ? "reported as valid" : null;
        });
        out.add(disposition);
        out.add(gated("CVE-2026-55265 huge disposition length",
                disposition.ok || alwaysRunAllocationCases, () -> {
                    Part part = parser.partHeaders(octets(CONTENT_DISPOSITION,
                            LENGTH_QUOTE, 0x87, 0xFF, 0xFF, 0xFF, 0x7F, ATTACHMENT), 8);
                    return part.valid ? "reported as valid" : null;
                }));
        return out;
    }

    /** A well-formed message with one part: a PDU must come back. */
    static List<Outcome> fullParsePassThrough(Parser parser) {
        List<Outcome> out = new ArrayList<>();
        out.add(check("full parse: part with headers and data", () -> {
            Object pdu = parser.parse(message(0x84, 0xA3,
                    0x01, // one part
                    0x0A, // part header length: content type and nine octets of headers
                    0x02, // part data length
                    0x83, // part content type
                    CONTENT_DISPOSITION, 0x04, ATTACHMENT, FILENAME, 'f', 0,
                    CONTENT_LOCATION, 'a', 0,
                    'h', 'i'), true);
            return pdu != null ? null : "no PDU was returned";
        }));
        return out;
    }

    /**
     * Whole malformed messages through the public entry point. A check holds when no PDU comes
     * back and nothing is thrown.
     */
    static List<Outcome> fullParseGuards(Parser parser, boolean alwaysRunAllocationCases) {
        List<Outcome> out = new ArrayList<>();
        Outcome headerLength = check("full parse: part header length beyond the data", () -> {
            // The stock parser returns no PDU for this message either. What shows that its own
            // code reaches the guard is that the guard has stepped in.
            int before = parser.guardHits();
            Object pdu = parser.parse(message(0x84, 0xA3,
                    0x01, // one part
                    0x09, // part header length; the part is four octets long
                    0x00, // part data length
                    0x83, // part content type
                    UNKNOWN_HEADER, 0xAA, 0xBB), false);
            if (pdu != null) return "a PDU was returned";
            return before < 0 || parser.guardHits() > before
                    ? null : "the parser did not reach the guard";
        });
        out.add(headerLength);
        out.add(gated("full parse: huge part header length (AOSP test)",
                headerLength.ok || alwaysRunAllocationCases, () -> {
                    Object pdu = parser.parse(message(0x84, 0xA3,
                            0x01, // one part
                            0x87, 0xFF, 0xFF, 0xFF, 0x7F, // part header length 0x7FFFFFFF
                            0x00, // part data length
                            0x83), false); // part content type
                    return pdu == null ? null : "a PDU was returned";
                }));

        Outcome disposition = check("full parse: disposition length beyond the data", () -> {
            Object pdu = parser.parse(message(0x84, 0xA3,
                    0x01, // one part
                    0x04, // part header length: content type and three octets of headers
                    0x00, // part data length
                    0x83, // part content type
                    CONTENT_DISPOSITION, 0x05, ATTACHMENT), true);
            return pdu == null ? null : "a PDU was returned";
        });
        out.add(disposition);
        out.add(gated("full parse: huge disposition length",
                disposition.ok || alwaysRunAllocationCases, () -> {
                    Object pdu = parser.parse(message(0x84, 0xA3,
                            0x01, // one part
                            0x09, // part header length: content type and eight octets of headers
                            0x00, // part data length
                            0x83, // part content type
                            CONTENT_DISPOSITION,
                            LENGTH_QUOTE, 0x87, 0xFF, 0xFF, 0xFF, 0x7F, // value length 0x7FFFFFFF
                            ATTACHMENT), true);
                    return pdu == null ? null : "a PDU was returned";
                }));
        return out;
    }

    private static Outcome gated(String name, boolean run, PduParserChecks.Body body) {
        return run ? check(name, body)
                : new Outcome(name, false, "not run: the guard is not in effect on this path");
    }

    private static String expectSkip(int actual, int expected, ByteArrayInputStream in,
            int octetsLeft) {
        if (actual != expected) return "returned " + actual + ", expected " + expected;
        return left(in, octetsLeft);
    }

    private static String left(ByteArrayInputStream in, int expected) {
        return in.available() == expected ? null
                : in.available() + " octets left, expected " + expected;
    }
}
