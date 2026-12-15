#include "systrap.h"
#include "netpol.h"

int loader_launch(int argc, char **argv, pid_t *out_pid) {
    if (argc < 1 || !argv || !argv[0]) {
        fprintf(stderr, CLR_RED "[-] Error: No target binary specified for execution.\n" CLR_RESET);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        perror("[-] fork failed");
        return -1;
    }

    if (pid == 0) {
        /* Child Process */
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0) {
            perror("[-] ptrace(PTRACE_TRACEME) failed in child");
            _exit(127);
        }

        /* Configure hardware RDTSC trapping if auto_spoof is active */
        if (g_cfg.auto_spoof) {
            prctl(PR_SET_TSC, PR_TSC_SIGSEGV);
        }

        /* Isolate target process from analyst terminal STDIN so it cannot steal TUI keystrokes */
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            if (devnull > 2) close(devnull);
        }

        /* If TUI or GUI is enabled, redirect child stdout and stderr to /dev/null so target print statements
         * do not collide with or distort the interactive forensic console */
        if (g_cfg.tui_enabled || g_cfg.gui_enabled) {
            int devnull_out = open("/dev/null", O_WRONLY);
            if (devnull_out >= 0) {
                dup2(devnull_out, STDOUT_FILENO);
                dup2(devnull_out, STDERR_FILENO);
                if (devnull_out > 2) close(devnull_out);
            }
        }

        /* Target output is untrusted and must never share the JSON telemetry pipe. */
        if (g_cfg.json_stream && dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
            _exit(127);
        }

        /* Stop child so parent tracer can attach and set options */
        raise(SIGSTOP);

        /* Execute target binary inside sandbox if --isolate enabled */
        if (g_cfg.isolate) {
            char *home_env = getenv("HOME");
            /* Worst case: ~18 fixed slots + up to 3 slots per /tmp-prefixed target
             * arg (--ro-bind dir dir) + argc for the final arg copy. Size for
             * 36 + 4*argc so the b_idx writes below can never overflow. */
            int bwrap_argc = 36 + 4 * argc;
            char **bwrap_argv = (char **)malloc(sizeof(char *) * (bwrap_argc + 1));
            int b_idx = 0;
            bwrap_argv[b_idx++] = "bwrap";
            bwrap_argv[b_idx++] = "--die-with-parent";
            bwrap_argv[b_idx++] = "--ro-bind";
            bwrap_argv[b_idx++] = "/";
            bwrap_argv[b_idx++] = "/";
            bwrap_argv[b_idx++] = "--dev";
            bwrap_argv[b_idx++] = "/dev";
            bwrap_argv[b_idx++] = "--proc";
            bwrap_argv[b_idx++] = "/proc";
            bwrap_argv[b_idx++] = "--tmpfs";
            bwrap_argv[b_idx++] = "/tmp";
            if (net_policy_get_mode() == NET_MODE_NONE) {
                bwrap_argv[b_idx++] = "--unshare-net";
            }
            if (home_env) {
                bwrap_argv[b_idx++] = "--tmpfs";
                bwrap_argv[b_idx++] = home_env;

                char local_dir[1024];
                snprintf(local_dir, sizeof(local_dir), "%s/.local", home_env);
                struct stat st_loc;
                if (stat(local_dir, &st_loc) == 0 && S_ISDIR(st_loc.st_mode)) {
                    bwrap_argv[b_idx++] = "--ro-bind";
                    bwrap_argv[b_idx++] = strdup(local_dir);
                    bwrap_argv[b_idx++] = strdup(local_dir);
                }
            }
            char cwd[1024];
            if (getcwd(cwd, sizeof(cwd))) {
                bwrap_argv[b_idx++] = "--ro-bind";
                bwrap_argv[b_idx++] = cwd;
                bwrap_argv[b_idx++] = cwd;
            }

            /* Mount target argument directories if they are located under /tmp */
            for (int a = 0; a < argc; a++) {
                if (argv[a] && strncmp(argv[a], "/tmp/", 5) == 0) {
                    char target_dir[1024];
                    strncpy(target_dir, argv[a], sizeof(target_dir) - 1);
                    target_dir[sizeof(target_dir) - 1] = '\0';
                    struct stat st;
                    if (stat(target_dir, &st) == 0) {
                        if (!S_ISDIR(st.st_mode)) {
                            char *sl = strrchr(target_dir, '/');
                            if (sl && sl != target_dir) *sl = '\0';
                        }
                        bwrap_argv[b_idx++] = "--ro-bind";
                        bwrap_argv[b_idx++] = strdup(target_dir);
                        bwrap_argv[b_idx++] = strdup(target_dir);
                    }
                }
            }

            for (int a = 0; a < argc; a++) {
                bwrap_argv[b_idx++] = argv[a];
            }
            bwrap_argv[b_idx] = NULL;

            execvp("bwrap", bwrap_argv);
            perror("[-] execvp bwrap failed (ensure bubblewrap is installed)");
            _exit(127);
        }

        /* Execute target binary directly */
        execvp(argv[0], argv);

        /* If execvp fails */
        perror("[-] execvp failed");
        _exit(127);
    }

    /* Parent Process */
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("[-] waitpid on child launch failed");
        return -1;
    }

    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGSTOP) {
        fprintf(stderr, CLR_RED "[-] Child did not stop with SIGSTOP as expected (status=0x%x)\n" CLR_RESET, status);
        return -1;
    }

    /* Configure Ptrace options for comprehensive multi-process hardware boundary tracing */
    unsigned long options = PTRACE_O_TRACESYSGOOD
                          | PTRACE_O_TRACEFORK
                          | PTRACE_O_TRACEVFORK
                          | PTRACE_O_TRACECLONE
                          | PTRACE_O_TRACEEXEC
                          | PTRACE_O_TRACEEXIT
                          | PTRACE_O_EXITKILL;

    if (ptrace(PTRACE_SETOPTIONS, pid, 0, options) < 0) {
        perror("[-] ptrace(PTRACE_SETOPTIONS) failed");
        return -1;
    }

    /* Restart child towards first syscall entry */
    if (ptrace(PTRACE_SYSCALL, pid, 0, 0) < 0) {
        perror("[-] initial ptrace(PTRACE_SYSCALL) failed");
        return -1;
    }

    *out_pid = pid;
    return 0;
}
