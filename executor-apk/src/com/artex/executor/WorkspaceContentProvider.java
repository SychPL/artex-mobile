package com.artex.executor;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;

/**
 * Signature-protected read-only ContentProvider (com.artex.permission.CONTROL_EXECUTOR)
 * that lets com.artex.app read rebuilt/patched APKs strictly from filesDir/workspace/
 * for installation via the Control Plane's Scoped Local ADB Bridge.
 */
public class WorkspaceContentProvider extends ContentProvider {
    public static final String AUTHORITY = "com.artex.executor.workspace";

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (mode != null && !mode.equals("r")) {
            throw new SecurityException("Read-only workspace provider");
        }
        String rawPath = uri != null ? uri.getPath() : null;
        if (rawPath == null || rawPath.isEmpty() || rawPath.contains("..")) {
            throw new SecurityException("Invalid workspace path: " + rawPath);
        }
        while (rawPath.startsWith("/")) {
            rawPath = rawPath.substring(1);
        }
        try {
            File wsRoot = new File(getContext().getFilesDir(), "workspace").getCanonicalFile();
            File target = new File(wsRoot, rawPath).getCanonicalFile();
            String rootPrefix = wsRoot.getPath() + File.separator;
            if (!target.getPath().startsWith(rootPrefix) || !target.isFile()) {
                throw new FileNotFoundException("Not a readable workspace file: " + rawPath);
            }
            return ParcelFileDescriptor.open(target, ParcelFileDescriptor.MODE_READ_ONLY);
        } catch (IOException e) {
            throw new FileNotFoundException("Failed resolving workspace file: " + e.getMessage());
        }
    }

    @Override
    public String getType(Uri uri) {
        String p = uri != null ? uri.getPath() : "";
        if (p != null && p.endsWith(".apk")) return "application/vnd.android.package-archive";
        return "application/octet-stream";
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        return null;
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
