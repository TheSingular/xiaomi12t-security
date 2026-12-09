package io.github.thesingular.secbackports;

import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.os.Process;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;

/**
 * Keeps a record of what the module did at each start of a hooked process.
 *
 * <p>The log buffer is no place for this: the lines of a busy process are pruned within
 * minutes, and the framework's own log is replaced at every boot. So each start appends one
 * line per fix to a small text file in the hooked application's own storage:
 * {@code files/secbackports-status.txt} in its device-protected data directory, which is
 * available before the first unlock. For the phone process that is
 * {@code /data/user_de/0/com.android.phone/files/secbackports-status.txt}. The file keeps the
 * last {@link #MAX_LINES} lines.
 */
final class StatusRecord {
    static final String FILE_NAME = "secbackports-status.txt";
    static final int MAX_LINES = 50;

    private StatusRecord() { }

    /**
     * Appends one line for a fix.
     *
     * @param fix short name of the fix, such as "mms-pdu-parser"
     * @param result what happened, on one line
     * @return the file that was written
     */
    static File append(ApplicationInfo app, String processName, String fix, String result)
            throws IOException {
        String base = app.deviceProtectedDataDir != null ? app.deviceProtectedDataDir : app.dataDir;
        if (base == null) throw new IOException("The application has no data directory");
        File dir = new File(base, "files");
        if (!dir.isDirectory() && !dir.mkdirs() && !dir.isDirectory()) {
            throw new IOException("Cannot create " + dir);
        }
        File file = new File(dir, FILE_NAME);

        List<String> lines = new ArrayList<>();
        if (file.isFile()) {
            try {
                lines.addAll(Files.readAllLines(file.toPath(), StandardCharsets.UTF_8));
            } catch (IOException unreadable) {
                // A damaged record is replaced rather than kept from being written.
                lines.clear();
            }
        }
        lines.add(OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS)
                + " module=" + ModuleMain.VERSION
                + " build=" + Build.VERSION.INCREMENTAL
                + " process=" + processName
                + " pid=" + Process.myPid()
                + " " + fix + ": " + result.replace('\n', ' ').replace('\r', ' '));
        if (lines.size() > MAX_LINES) {
            lines = new ArrayList<>(lines.subList(lines.size() - MAX_LINES, lines.size()));
        }

        // Write a complete new file and move it into place, so a reader never sees half of it.
        File fresh = new File(dir, FILE_NAME + ".tmp");
        Files.write(fresh.toPath(), lines, StandardCharsets.UTF_8);
        Files.move(fresh.toPath(), file.toPath(),
                StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        return file;
    }
}
