package com.artex.app;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileNotFoundException;

/**
 * Minimal read-only ContentProvider that exposes only the bundled headless
 * com.artex.executor APK from cacheDir to Android's system PackageInstaller.
 */
public class ApkContentProvider extends ContentProvider {
    public static final String AUTHORITY = "com.artex.app.installer";
    public static final String EXECUTOR_PATH = "/executor.apk";
    public static final String EXECUTOR_CACHE_FILE = "artex-executor.apk";
    public static final String APK_MIME = "application/vnd.android.package-archive";

    @Override
    public boolean onCreate() {
        return true;
    }

    private File resolveApk(Uri uri) throws FileNotFoundException {
        if (uri == null || !EXECUTOR_PATH.equals(uri.getPath())) {
            throw new SecurityException("Unauthorized APK URI: " + uri);
        }
        File apk = new File(getContext().getCacheDir(), EXECUTOR_CACHE_FILE);
        if (!apk.exists()) {
            throw new FileNotFoundException("Bundled executor APK not staged at " + apk);
        }
        return apk;
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (mode != null && !mode.equals("r")) {
            throw new SecurityException("Read-only provider");
        }
        return ParcelFileDescriptor.open(resolveApk(uri), ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override
    public String getType(Uri uri) {
        return EXECUTOR_PATH.equals(uri != null ? uri.getPath() : null) ? APK_MIME : null;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        try {
            File apk = resolveApk(uri);
            String[] cols = (projection != null && projection.length > 0)
                    ? projection
                    : new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE};
            MatrixCursor cursor = new MatrixCursor(cols, 1);
            Object[] row = new Object[cols.length];
            for (int i = 0; i < cols.length; i++) {
                if (OpenableColumns.DISPLAY_NAME.equals(cols[i])) {
                    row[i] = EXECUTOR_CACHE_FILE;
                } else if (OpenableColumns.SIZE.equals(cols[i])) {
                    row[i] = apk.length();
                }
            }
            cursor.addRow(row);
            return cursor;
        } catch (FileNotFoundException e) {
            return null;
        }
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException("Read-only provider");
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("Read-only provider");
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("Read-only provider");
    }
}
