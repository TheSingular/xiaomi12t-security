// SPDX-License-Identifier: MIT
//
// Decodes images with the phone's own platform decoders and prints one line per
// image: the file, the size and the SHA-256 of the decoded pixels (ARGB_8888), or
// the error. Run with app_process, see native/README.md.
//
//   ImageCheck [--retriever] [--maps] <file>...
//
// Default: BitmapFactory, which decodes in this process (Skia; PNG through
// libpng.so). --retriever: MediaMetadataRetriever.getImageAtIndex(0), which
// decodes HEIF and AVIF images in the media server. --maps: at the
// end, print the lines of /proc/self/maps that name libpng, to show which
// library this process used.
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.media.MediaMetadataRetriever;
import java.io.BufferedReader;
import java.io.FileReader;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.TreeSet;

public final class ImageCheck {
    private ImageCheck() {}

    public static void main(String[] args) throws Exception {
        boolean retriever = false;
        boolean maps = false;
        for (String arg : args) {
            if (arg.equals("--retriever")) {
                retriever = true;
                continue;
            }
            if (arg.equals("--maps")) {
                maps = true;
                continue;
            }
            System.out.println(arg + " " + (retriever ? viaRetriever(arg) : viaBitmapFactory(arg)));
        }
        if (maps) {
            TreeSet<String> libs = new TreeSet<>();
            try (BufferedReader r = new BufferedReader(new FileReader("/proc/self/maps"))) {
                for (String line; (line = r.readLine()) != null; ) {
                    int at = line.indexOf('/');
                    if (at >= 0 && line.contains("libpng")) libs.add(line.substring(at));
                }
            }
            for (String lib : libs) System.out.println("maps " + lib);
        }
    }

    private static String viaBitmapFactory(String path) {
        try {
            BitmapFactory.Options options = new BitmapFactory.Options();
            options.inPreferredConfig = Bitmap.Config.ARGB_8888;
            return describe(BitmapFactory.decodeFile(path, options));
        } catch (Throwable t) {
            return "error " + t;
        }
    }

    private static String viaRetriever(String path) {
        MediaMetadataRetriever retriever = new MediaMetadataRetriever();
        try {
            retriever.setDataSource(path);
            String count = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_IMAGE_COUNT);
            return describe(retriever.getImageAtIndex(0)) + " (images " + count + ")";
        } catch (Throwable t) {
            return "error " + t;
        } finally {
            try {
                retriever.release();
            } catch (Throwable ignored) {
                // nothing to do
            }
        }
    }

    private static String describe(Bitmap bitmap) throws Exception {
        if (bitmap == null) return "null";
        Bitmap argb = bitmap.getConfig() == Bitmap.Config.ARGB_8888
                ? bitmap : bitmap.copy(Bitmap.Config.ARGB_8888, false);
        ByteBuffer pixels = ByteBuffer.allocate(argb.getByteCount());
        argb.copyPixelsToBuffer(pixels);
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(pixels.array());
        StringBuilder hex = new StringBuilder();
        for (byte b : digest) hex.append(String.format("%02x", b));
        return argb.getWidth() + "x" + argb.getHeight() + " " + hex;
    }
}
