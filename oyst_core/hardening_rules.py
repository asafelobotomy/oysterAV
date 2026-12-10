"""The kernel settings the System hardening card checks and the Harden button sets."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SysctlRule:
    key: str
    want: int
    title: str
    why: str
    at_least: bool = True
    # The ``default`` twin the kernel combines with this one (it uses the larger value for an
    # interface); the Harden file sets both, or new interfaces would keep the old value.
    also: str = ""
    # A bitmask of allowed functions (kernel.sysrq): good when no bit outside ``want`` is set
    # and the value isn't 1, which means "everything".
    mask: bool = False

    def good(self, value: int) -> bool:
        if self.mask:
            return value != 1 and value & ~self.want == 0
        return value >= self.want if self.at_least else value <= self.want

    def safe_value(self, current: int) -> int:
        """The value Harden writes: never looser than ``current``."""
        if self.mask:
            return self.want if current == 1 else current & self.want
        return max(current, self.want) if self.at_least else min(current, self.want)


# The kernel settings the KSPP and distro hardening guides agree on, limited to ones that don't
# break a desktop (no ptrace_scope=2/3, no disabling user namespaces, which Flatpak and browsers
# need). ``want`` is the safe value; ``at_least`` allows stricter ones.
SYSCTL_RULES: tuple[SysctlRule, ...] = (
    SysctlRule(
        "kernel.kptr_restrict",
        1,
        "Kernel pointers hidden",
        "Hides kernel addresses from users, which exploits use to find their target.",
    ),
    SysctlRule(
        "kernel.dmesg_restrict",
        1,
        "Kernel log restricted",
        "Only admins can read the kernel log, which can leak addresses.",
    ),
    SysctlRule(
        "kernel.yama.ptrace_scope",
        1,
        "Process snooping limited",
        "A program can only debug its own children, so malware can't read other apps' memory.",
    ),
    SysctlRule(
        "kernel.unprivileged_bpf_disabled",
        1,
        "Unprivileged BPF off",
        "Stops users loading BPF programs, a common kernel exploit path.",
    ),
    SysctlRule(
        "net.core.bpf_jit_harden",
        2,
        "BPF JIT hardened",
        "Blinds constants in JIT-compiled BPF against JIT spraying.",
    ),
    SysctlRule(
        "kernel.randomize_va_space",
        2,
        "Full memory randomisation",
        "ASLR for stack, libraries and heap.",
    ),
    SysctlRule(
        "kernel.kexec_load_disabled",
        1,
        "Kernel replacement blocked",
        "Stops a root exploit from loading a new kernel without a reboot.",
    ),
    SysctlRule(
        "fs.protected_symlinks",
        1,
        "Symlink attacks blocked",
        "Stops tricks with links in shared folders like /tmp.",
    ),
    SysctlRule(
        "fs.protected_hardlinks",
        1,
        "Hardlink attacks blocked",
        "Users can't hardlink files they don't own.",
    ),
    SysctlRule(
        "fs.protected_fifos",
        1,
        "FIFO attacks blocked",
        "Limits opening other users' pipes in shared folders.",
    ),
    SysctlRule(
        "fs.protected_regular",
        2,
        "Shared-folder file attacks blocked",
        "Limits opening other users' files in shared folders.",
    ),
    SysctlRule(
        "fs.suid_dumpable",
        0,
        "No core dumps from setuid programs",
        "Crashing a privileged program can't leak its memory to a file.",
        at_least=False,
    ),
    SysctlRule(
        "dev.tty.ldisc_autoload",
        0,
        "Line disciplines load only for admins",
        "Users can't make the kernel load rarely used TTY modules, an old exploit path.",
        at_least=False,
    ),
    SysctlRule(
        "dev.tty.legacy_tiocsti",
        0,
        "Typing into other terminals blocked",
        "A program can't push keystrokes into a terminal it shares, so a sandboxed or su'd "
        "program can't type commands into yours.",
        at_least=False,
    ),
    SysctlRule(
        "vm.unprivileged_userfaultfd",
        0,
        "userfaultfd for admins only",
        "Takes away a tool kernel exploits use to win race conditions.",
        at_least=False,
    ),
    SysctlRule(
        "kernel.sysrq",
        176,
        "Magic SysRq limited",
        "Keeps the safe keys (sync, read-only remount, reboot) and drops the ones that dump "
        "memory, kill every program or change the console from the keyboard.",
        mask=True,
    ),
    SysctlRule(
        "kernel.perf_event_paranoid",
        2,
        "Performance counters limited",
        "Users can only profile their own programs, not the kernel or others.",
    ),
    SysctlRule(
        "net.ipv4.tcp_syncookies",
        1,
        "SYN flood protection",
        "Keeps the network stack up under a SYN flood.",
    ),
    SysctlRule(
        "net.ipv4.conf.all.rp_filter",
        1,
        "Spoofed packets dropped",
        "Drops packets whose source address can't be routed back.",
        also="net.ipv4.conf.default.rp_filter",
    ),
    SysctlRule(
        "net.ipv4.conf.all.accept_redirects",
        0,
        "ICMP redirects ignored",
        "Other machines can't reroute this one's traffic.",
        at_least=False,
        also="net.ipv4.conf.default.accept_redirects",
    ),
    SysctlRule(
        "net.ipv6.conf.all.accept_redirects",
        0,
        "IPv6 redirects ignored",
        "Same as above, for IPv6.",
        at_least=False,
        also="net.ipv6.conf.default.accept_redirects",
    ),
    SysctlRule(
        "net.ipv4.conf.all.secure_redirects",
        0,
        "Gateway redirects ignored",
        "Even the router can't quietly reroute this computer's traffic.",
        at_least=False,
        also="net.ipv4.conf.default.secure_redirects",
    ),
    SysctlRule(
        "net.ipv4.conf.all.send_redirects",
        0,
        "No redirects sent",
        "A desktop isn't a router, so it never tells others to reroute.",
        at_least=False,
        also="net.ipv4.conf.default.send_redirects",
    ),
    SysctlRule(
        "net.ipv4.conf.all.accept_source_route",
        0,
        "Source-routed packets dropped",
        "A sender can't pick the path its packets take through this computer.",
        at_least=False,
    ),
    SysctlRule(
        "net.ipv6.conf.all.accept_source_route",
        0,
        "IPv6 source routing dropped",
        "Same as above, for IPv6.",
        at_least=False,
    ),
    SysctlRule(
        "net.ipv4.icmp_echo_ignore_broadcasts",
        1,
        "Broadcast pings ignored",
        "This computer can't be used to flood others (smurf attack).",
    ),
    SysctlRule(
        "net.ipv4.conf.all.log_martians",
        1,
        "Impossible packets logged",
        "Packets with impossible addresses go to the kernel log, a sign of spoofing.",
    ),
    SysctlRule(
        "net.ipv4.tcp_rfc1337",
        1,
        "TIME-WAIT attacks blocked",
        "Stray packets can't tear down connections that are closing.",
    ),
    SysctlRule(
        "net.ipv6.conf.default.use_tempaddr",
        2,
        "IPv6 privacy addresses",
        "Connections out use a changing IPv6 address, so sites can't follow this device "
        "by its hardware address.",
    ),
)
