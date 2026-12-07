package com.artex.executor;

import android.app.Activity;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.os.Process;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.File;

public class MainActivity extends Activity {
    private TextView statusView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 96, 48, 48);
        root.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));

        TextView title = new TextView(this);
        title.setText("ARTEX Isolated Executor");
        title.setTextSize(22f);
        root.addView(title);

        statusView = new TextView(this);
        statusView.setPadding(0, 24, 0, 32);
        refreshStatus();
        root.addView(statusView);

        Button startBtn = new Button(this);
        startBtn.setText("Start Executor Service");
        startBtn.setOnClickListener(v -> {
            sendAction(ExecutorService.ACTION_START, true);
            statusView.postDelayed(this::refreshStatus, 600);
        });
        root.addView(startBtn);

        Button stopBtn = new Button(this);
        stopBtn.setText("Stop Executor Service");
        stopBtn.setOnClickListener(v -> {
            sendAction(ExecutorService.ACTION_STOP, false);
            statusView.postDelayed(this::refreshStatus, 600);
        });
        root.addView(stopBtn);

        Button resetWsBtn = new Button(this);
        resetWsBtn.setText("Reset Workspace");
        resetWsBtn.setOnClickListener(v -> {
            sendAction(ExecutorService.ACTION_RESET_WORKSPACE, false);
            statusView.postDelayed(this::refreshStatus, 600);
        });
        root.addView(resetWsBtn);

        Button resetRootfsBtn = new Button(this);
        resetRootfsBtn.setText("Reset Verified Debian Rootfs");
        resetRootfsBtn.setOnClickListener(v -> {
            sendAction(ExecutorService.ACTION_RESET_ROOTFS, true);
            statusView.postDelayed(this::refreshStatus, 1200);
        });
        root.addView(resetRootfsBtn);

        setContentView(root);
    }

    private void sendAction(String action, boolean fg) {
        Intent i = new Intent(this, ExecutorService.class);
        i.setAction(action);
        if (fg && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(i);
        } else {
            startService(i);
        }
    }

    private void refreshStatus() {
        boolean hasRootfs = new File(getFilesDir(), "rootfs/bin/bash").exists();
        statusView.setText(
                "Package: " + getPackageName() + "\n" +
                "Linux UID: " + Process.myUid() + "\n" +
                "PID: " + Process.myPid() + "\n" +
                "Debian PRoot Ready: " + hasRootfs + "\n" +
                "Running: " + ExecutorService.isRunning() + "\n" +
                "Status: " + ExecutorService.getLastStatus()
        );
    }
}
