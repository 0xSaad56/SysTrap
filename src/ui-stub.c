/*
 * gui-stub.c — compiled in place of gui.c when GTK3 is unavailable.
 * SysTrap is TUI-first; the heavyweight GTK dashboard is optional.
 * Build with GTK:  make GUI=1   (requires pkg-config gtk+-3.0)
 */
#include "systrap.h"
#include "gui.h"

int gui_is_available(void) {
    return 0;
}

int gui_init_and_run(systrap_config_t *cfg) {
    (void)cfg;
    fprintf(stderr,
        CLR_YELLOW
        "[!] SysTrap was built without the GTK3 graphical interface.\n"
        "    Rebuild with 'make GUI=1' (needs libgtk-3-dev) to enable --gui,\n"
        "    or run the terminal dashboard with --tui.\n"
        CLR_RESET);
    return -1;
}
