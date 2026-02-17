#!/usr/bin/env python3

import os
import re
import sys
import shutil
import socket
import platform
import subprocess
from data import *
from glob import glob
from datetime import datetime


DEFAULT_RULES_FILENAME = '00-siem.rules'
BACKUP_SUFFIX = ".backup.{0}".format(datetime.now().strftime('%m_%d-%H:%M'))


def print_help():
    print("""Usage: %s [OPTIONS]...                                                         \n"""
          """                                                                               \n"""
          """Configure host for PT MaxPatrol SIEM.                                          \n"""
          """--help, -h                     print this help page                            \n"""
          """                                                                               \n"""
          """Required:                                                                      \n"""
          """--dst=DST1[,DST2]...           destinations for rsyslog profile in the format  \n"""
          """                               {"tcp" or "udp"}:{IP or Hostname}:{Port}, f.i:  \n"""
          """                                   tcp:192.168.0.100:1468                      \n"""
          """                                   udp:remote.server:514                       \n"""
          """                                                                               \n"""
          """Optional:                                                                      \n"""
          """--noconfirm                    do not ask for confirmation                     \n"""
          """--confirm                      always ask for confirmation                     \n"""
          """--quiet                        do not print output                             \n"""
          """--files=FILE1[,FILE2]...       files with auditd rules to be written           \n"""
          """                               If not set these files will be created:         \n"""
          """                                   /etc/audit/audit.rules                      \n"""
          """                                   /etc/audit/rules.d/%s                       \n"""
          """--syslog_service=NAME          name of syslog service                          \n"""
          """                                   (syslogd / rsyslog / syslog-ng)  \n"""
          """--restart                      restart auditd and rsyslog daemons              \n"""
          """--highload                     system is highloaded                            \n"""
          % (sys.argv[0], DEFAULT_RULES_FILENAME))


def red(prt: str) -> str:
    return "\033[91m{0}\033[00m".format(prt)


def green(prt: str) -> str:
    return "\033[92m{0}\033[00m".format(prt)


def bold(prt: str) -> str:
    return "\033[1m{0}\033[00m".format(prt)


def write_config(filename: str, create_new=False):
    def wrapper(func):

        def inner(*args, **kwargs):
            filename_overwritten = kwargs.get('filename', filename)
            try:
                with open(filename_overwritten) as fd:
                    content = fd.read().splitlines()
            except:
                if create_new:
                    print(bold("\n{0} will be created".format(filename_overwritten)))
                    f = open(filename_overwritten, 'w')
                    f.close()
                    content = []
                    os.chmod(filename_overwritten, 0o600)
                else:
                    print(red("\nFile {0} not found. Skipping configuration.".format(filename_overwritten)), file=sys.stderr)
                    if confirm:
                        proceed = input("Continue? [y/N]: ").strip() or 'n'
                        if not proceed.lower().startswith('y'):
                            sys.exit(1)
                    return

            kwargs.update(dict(content=content))
            new_content, colored_content, changed = func(*args, **kwargs)

            if verbose:
                print(bold("\nProposed changes to the file {0}:".format(filename_overwritten)))
                if changed:
                    print(colored_content)
                else:
                    print("No changes.")

            if not changed or filename_overwritten not in files_for_backup_cp + files_for_backup_mv:
                return

            if os.path.exists(filename_overwritten) and confirm:
                overwrite = input("File {0} exists. Overwrite? [y/N]: ".format(filename_overwritten)).strip() or 'n'
                if not overwrite.lower().startswith('y'):
                    print(red("Aborted."))
                    return

            try:
                with open(filename_overwritten, 'w') as fd:
                    fd.write(new_content)
            except:
                print(red("\nError writing {0}. Please ensure that path exists.".format(filename_overwritten)), file=sys.stderr)

            if verbose:
                print(bold("File written: {0}".format(filename_overwritten)))

        return inner

    return wrapper


def run_command(command: str, target_code: int, msg: str, success: str, failure: str):
    stdout = None
    stderr = None

    process = subprocess.run(command.split(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    if (process.stdout is not None) and (process.stdout.decode().strip() != ""):
        stdout = process.stdout.decode().strip()
    if (process.stderr is not None) and (process.stderr.decode().strip() != ""):
        stderr = process.stderr.decode().strip()

    if verbose:
        if process.returncode != target_code:
            print("{0}: {1}".format(msg, red(failure)))
        else:
            print("{0}: {1}".format(msg, green(success)))

        if stdout:
            print(stdout)
        if stderr:
            print(stderr)

    return process.returncode, stdout, stderr


def gen_auditd_rules(auditd_ver: tuple) -> str:
    # Detecting system architecture
    arch = platform.machine()

    if not arch:
        print("Couldn't detect arch: x86_64 is used")
        arch = "x86_64"

    if verbose:
        print("Architecture detected: {0}".format(arch))

    # Detecting Linux version
    tmp = re.search(r'[\d.]+', platform.uname()[2])
    if tmp:
        linux_ver = tmp.group(0)
        if verbose:
            print("Linux version detected: {0}".format(linux_ver))
    else:
        print(red("Couldn't detect Linux version"), file=sys.stderr)
        sys.exit(1)

    linux_ver = tuple(int(v) for v in linux_ver.split('.'))

    # Detecting UID_MIN
    with open('/etc/login.defs', 'r') as fd:
        content = fd.read()
        tmp = re.search(r'^\s*UID_MIN\s+(\d+)', content, re.M)
        if tmp:
            uid_min = tmp.group(1)
            if verbose:
                print("Found UID_MIN: {0}".format(uid_min))
        else:
            uid_min = "1000"
            if verbose:
                print("UID_MIN not found. Using {0}".format(uid_min))

    never_exit = "-a never,exit"

    ruleset_x64 = []
    ruleset_x32 = []

    print(bold("\nFinding utils to exclude"))
    max_len = len(max(EXCLUDES.keys(), key=len))

    for exe in EXCLUDES.keys():
        file = shutil.which(exe)

        if file:
            print("Finding {0}:{3}{1} ({2})".format(exe, green("FOUND"), file, ' ' * (max_len - len(exe) + 2)))
            ruleset_x64 += ["{0} -F arch=b64 -S {1} -F exe={2}".format(never_exit, ",".join(EXCLUDES[exe]), file)]
            ruleset_x32 += ["{0} -F arch=b32 -S {1} -F exe={2}".format(never_exit, ",".join(EXCLUDES[exe]).replace('accept,', ''), file)]
        else:
            print("Finding {0}:{2}{1}".format(exe, red("NOT FOUND"), ' ' * (max_len - len(exe) + 2)))

    # Apply changes
    # backlog_wait_time
    if auditd_ver < (2, 6):
        backlog_wait_time = "# "
    else:
        backlog_wait_time = ""

    # finit_module
    if linux_ver < (3, 8):
        finit_module = "# "
    else:
        finit_module = ""

    # Interfield comparison (-C)
    if auditd_ver < (2, 2):
        field_comp = "# "
    else:
        field_comp = ""

    with open('auditd_00-siem.rules.pattern', 'r') as fd:
        ruleset = fd.read()
        ruleset = ruleset.format(backlog_wait_time, '\n'.join(ruleset_x64), '\n'.join(ruleset_x32),
                                 finit_module, field_comp)
        if auditd_ver < (2, 6):
            ruleset = re.sub(r'(.*)exe=(.*)', r'# \g<0>', ruleset)

        ruleset = ruleset.replace('<UID_MIN>', uid_min)

    return ruleset


@write_config('/etc/audit/auditd.conf')
def make_auditd_config(auditd_ver: tuple, content: list):
    if auditd_ver < (2, 6):
        log_format = "RAW"
    else:
        log_format = "ENRICHED"

    content_colored = ""
    new_content = ""
    changed = False

    settings_map = {
        'log_format': log_format,
        'name_format': 'NUMERIC',
        'disp_qos': 'lossless',
        'write_logs': 'no'
    }

    for line in content:
        found = False
        for key, value in settings_map.items():
            if re.search(r"^\s*{0}".format(key), line, re.M | re.I):
                found = True
                if not re.search(r"^\s*{0}\s*=\s*{1}\s*$".format(key, value), line, re.M | re.I):
                    new_content += "{0} = {1}\n".format(key, value)
                    content_colored += red("- {0}\n".format(line))
                    content_colored += green("+ {0} = {1}\n".format(key, value))
                    changed = True
                else:
                    new_content += "{0}\n".format(line)
                    content_colored += "{0}\n".format(line)
                settings_map[key] = "<is_used>"

        if not found:
            new_content += "{0}\n".format(line)
            content_colored += "{0}\n".format(line)

    for key, value in settings_map.items():
        if settings_map[key] != "<is_used>":
            new_content += "{0} = {1}\n".format(key, value)
            content_colored += green("+ {0} = {1}\n".format(key, value))
            changed = True

    return new_content, content_colored, changed


@write_config('/etc/hosts')
def make_hosts_config(content: list):
    hostname = socket.gethostname()
    try:
        ip_addr = socket.gethostbyname(hostname)
    except:
        ip_addr = "127.0.0.1"

    if ip_addr.startswith('127.'):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(('1.1.1.1', 53))
        ip_addr = sock.getsockname()[0]
        sock.close()

    content_colored = ""
    new_content = ""
    changed = False
    found = False

    for line in content:
        if not re.search(r"^\s*{0}\s+{1}.*$".format(ip_addr, hostname), line, re.M):
            if re.search(r"^[^#]*(127\.0\.0\.1|127\.0\.1\.1|::1)\s+{0}.*$".format(hostname), line, re.M):
                new_content += "# {0}\n".format(line)
                content_colored += red("- {0}\n".format(line))
                content_colored += green("+ # {0}\n".format(line))
                changed = True
            else:
                new_content += "{0}\n".format(line)
                content_colored += "{0}\n".format(line)
        else:
            found = True
            new_content += "{0}\n".format(line)
            content_colored += "{0}\n".format(line)

    if not found:
        new_content += "{0}\t{1}\n".format(ip_addr, hostname)
        content_colored += green("+ {0}\t{1}\n".format(ip_addr, hostname))
        changed = True

    return new_content, content_colored, changed


@write_config('/etc/audisp/plugins.d/syslog.conf')
def make_audispd_config(content, **kwargs):
    content_colored = ""
    new_content = ""
    changed = False

    settings_map = {
        'active': 'yes',
        'args': 'LOG_LOCAL6'
    }

    for line in content:
        found = False
        for key, value in settings_map.items():
            if re.search(r"^\s*{0}".format(key), line, re.M | re.I):
                found = True
                if not re.search(r"^\s*{0}\s*=\s*{1}\s*$".format(key, value), line, re.M | re.I):
                    new_content += "{0} = {1}\n".format(key, value)
                    content_colored += red("- {0}\n".format(line))
                    content_colored += green("+ {0} = {1}\n".format(key, value))
                    changed = True
                else:
                    new_content += "{0}\n".format(line)
                    content_colored += "{0}\n".format(line)
                settings_map[key] = "<is_used>"

        if not found:
            new_content += "{0}\n".format(line)
            content_colored += "{0}\n".format(line)

    for key, value in settings_map.items():
        if settings_map[key] != "<is_used>":
            new_content += "{0} = {1}\n".format(key, value)
            content_colored += green("+ {0} = {1}\n".format(key, value))
            changed = True

    return new_content, content_colored, changed


@write_config('/etc/rsyslog.conf')
def make_rsyslog_config(content: list):
    found_include = False
    content_colored = ""
    new_content = ""
    changed = False
    settings_map = {}
    joined_content = '\n'.join(content)

    old_syntax = {
        'modules': {
            'imjournal': {
                'imjournalRateLimitBurst': '20000',
                'imjournalRatelimitInterval': '15'
            },
            'imuxsock': {
                'SystemLogRateLimitBurst': '20000',
                'SystemLogRateLimitInterval': '15'
            }
        },
        'regexp': r'^\s*\$ModLoad\s+{0}'
    }

    rainer_syntax = {
        'modules': {
            'imjournal': {
                'Ratelimit.Burst': '20000',
                'Ratelimit.Interval': '15'
            },
            'imuxsock': {
                'SysSock.RateLimit.Burst': '20000',
                'SysSock.RateLimit.Interval': '15'
            }
        },
        'regexp': r'^module\(load="{0}"\s*(?P<params>(.|\s)*?)\)'
    }

    old_include_regex = r"^\s*\$IncludeConfig\s+/etc/rsyslog\.d/\*\.conf"
    new_include_regex = r"^\s*include\(.*\s*file=\"/etc/rsyslog\.d/\*\.conf\"\s*[^\)]*\)"

    if (
        re.search(old_include_regex, joined_content, re.M)
        or re.search(new_include_regex, joined_content, re.M)
    ):
        found_include = True

    if os.path.exists('/etc/systemd/journald.conf'):
        make_journald_config()

    # Old syntax
    for module in old_syntax['modules'].keys():
        old_match = re.search(old_syntax['regexp'].format(module), joined_content, re.M)
        if old_match:
            settings_map.update(old_syntax['modules'][module])

    if settings_map != {}:
        for line in content:
            found = False
            for key, value in settings_map.items():
                if re.search(r"^\s*\${0}".format(key), line, re.M | re.I):
                    found = True
                    if not re.search(r"^\s*\${0}\s+{1}\s*$".format(key, value), line, re.M | re.I):
                        new_content += "${0}\t{1}\n".format(key, value)
                        content_colored += red("- {0}\n".format(line))
                        content_colored += green("+ ${0}\t{1}\n".format(key, value))
                        changed = True
                    else:
                        new_content += "{0}\n".format(line)
                        content_colored += "{0}\n".format(line)
                    settings_map[key] = "<is_used>"

            if not found:
                new_content += "{0}\n".format(line)
                content_colored += "{0}\n".format(line)

        for key, value in settings_map.items():
            if settings_map[key] != "<is_used>":
                new_content += "${0}\t{1}\n".format(key, value)
                content_colored += green("+ ${0}\t{1}\n".format(key, value))
                changed = True

    # RainerScript syntax
    if new_content == "":
        new_content = joined_content
        content_colored = joined_content

    new_content = re.sub(r'(^\#.*)|(\s+\#.*)', '', new_content)
    content_colored = re.sub(r'(^\#.*)|(\s+\#.*)', '', content_colored)

    for module in rainer_syntax['modules'].keys():
        module_match = re.search(rainer_syntax['regexp'].format(module), new_content, re.M)
        if module_match:
            if module_match.group('params'):
                module_params = module_match.group('params')
                module_params = re.sub(r'\s{2,}', ' ', module_params)
                module_old = {k: v.strip('"') for k, v in re.findall(r'(\S+)=(".*?"|\S+)', module_params)}
            else:
                module_old = {}

            for key, value in module_old.items():
                if key not in rainer_syntax['modules'][module].keys():
                    rainer_syntax['modules'][module].update({key: value})

            new_module = ""
            for key, value in rainer_syntax['modules'][module].items():
                new_module += '{0}="{1}" '.format(key, value)

            new_content = re.sub(
                rainer_syntax['regexp'].format(module),
                'module(load="{0}" {1})'.format(module, new_module.strip()),
                new_content,
                flags=re.M
            )

            content_colored = re.sub(
                rainer_syntax['regexp'].format(module),
                red('- {0}'.format(module_match.group(0))) + '\n' + green(
                    '+ module(load="{0}" {1})'.format(module, new_module.strip())),
                content_colored,
                flags=re.M
            )
            changed = True

    if not found_include:
        new_content += "$IncludeConfig /etc/rsyslog.d/*.conf"
        content_colored += green("+ $IncludeConfig /etc/rsyslog.d/*.conf")
        changed = True

    return new_content, content_colored, changed


@write_config('/etc/syslog-ng/conf.d/10-siem.conf', create_new=True)
def make_syslogng_profile_config(destinations, content):
    actions = {
        'udp': """filter pt_siem_filter {{ not facility(mail, lpr, news, uucp, cron); }};  \n"""
               """destination siem_agent_udp {{ udp("{host}" port({port})); }};            \n"""
               """log {{                                                                   \n"""
               """    source({system_src});                                                \n"""
               """    filter(pt_siem_filter);                                              \n"""
               """    destination(siem_agent_udp);                                         \n"""
               """}};                                                                      \n"""
               """                                                                         \n"""
               """@define allow-config-dups 1                                              \n"""
               """filter f_syslog3 {{                                                      \n"""
               """    not facility(auth, authpriv, mail, local6) and not filter(f_debug);  \n"""
               """}};                                                                      \n"""
               """filter f_messages {{                                                     \n"""
               """    level(info,notice,warn)                                              \n"""
               """    and not facility(auth,authpriv,cron,daemon,mail,news,local6);        \n"""
               """}};                                                                      \n"""
               """                                                                         \n""",
        'tcp': """filter pt_siem_filter {{ not facility(local6); }};                                 \n"""
               """destination siem_agent_tcp {{ tcp("{host}" port({port}) log-fifo-size(1000)); }};  \n"""
               """log {{                                                                             \n"""
               """    source({system_src});                                                          \n"""
               """    filter(pt_siem_filter);                                                        \n"""
               """    destination(siem_agent_tcp); flags(flow-control);                              \n"""
               """}};                                                                                \n"""
               """                                                                                   \n"""
               """@define allow-config-dups 1                                                        \n"""
               """filter f_syslog3 {{                                                                \n"""
               """    not facility(auth, authpriv, mail, local6) and not filter(f_debug);            \n"""
               """}};                                                                                \n"""
               """filter f_messages {{                                                               \n"""
               """    level(info,notice,warn)                                                        \n"""
               """    and not facility(auth,authpriv,cron,daemon,mail,news,local6);                  \n"""
               """}};                                                                                \n"""
               """                                                                                   \n"""
    }

    system_src_regex = r"^\s*source\s+(\S+)\s*{[^{}]*system\(\)\s*;[^{}]*}"
    system_src = "s_src"

    with open('/etc/syslog-ng/syslog-ng.conf', 'r') as fd:
        main_config_content = fd.read()
        match = re.search(system_src_regex, main_config_content, re.M)

        if match:
            system_src = match.group(1)
        else:
            print(bold("Source with system() not found. Using '{0}' value...".format(system_src)), file=sys.stderr)

    content_colored = ""
    new_content = ""

    for dst in destinations:
        if re.search(r"^(tcp|udp):(\S+):(\d+)$", dst):
            match = re.match(r"^(tcp|udp):(\S+):(\d+)$", dst)
            proto = match.group(1)
            host = match.group(2)
            port = match.group(3)
            if proto not in ["tcp", "udp"]:
                print(red("Incorrect protocol {0} for destination {1}. Skipped".format(proto, dst)), file=sys.stderr)
                continue
            else:
                new_content += actions[proto].format(host=host, port=port, system_src=system_src)
                content_colored += green("+ {0}".format(actions[proto].format(host=host, port=port, system_src=system_src)))
        else:
            print(red("Incorrect format for destination {0}. Skipped".format(dst)), file=sys.stderr)
            continue

    return new_content, content_colored, True


@write_config('/etc/rsyslog.d/10-siem.conf', create_new=True)
def make_rsyslog_profile_config(destinations, content):
    actions = {
        'tcp': """    action(                                           \n"""
               """        type="omfwd" name="pt_{destination}"          \n"""
               """        protocol="tcp" target="{host}" port="{port}"  \n"""
               """        action.repeatedmsgcontainsoriginalmsg="off"   \n"""
               """        action.resumeRetryCount="-1"                  \n"""
               """        queue.type="LinkedList"                       \n"""
               """        queue.filename="syslog_queue"                 \n"""
               """        queue.saveOnShutdown="on"                     \n"""
               """        queue.maxDiskSpace="1024m"                    \n"""
               """        queue.timeoutEnqueue="0"                      \n"""
               """    )                                                 \n""",
        'udp': """    action(                                           \n"""
               """        type="omfwd" name="pt_{destination}"          \n"""
               """        protocol="udp" target="{host}" port="{port}"  \n"""
               """        action.repeatedmsgcontainsoriginalmsg="off"   \n"""
               """    )                                                 \n"""
    }

    condition = '($syslogfacility-text == "local6" or $syslogpriority-text == "info") and not re_match($syslogfacility-text,"(mail|lpr|news|uucp)")'
    content_colored = ""
    new_content = ""

    for dst in destinations:
        if re.search(r"^(tcp|udp):(\S+):(\d+)$", dst):
            match = re.match(r"^(tcp|udp):(\S+):(\d+)$", dst)
            proto = match.group(1)
            host = match.group(2)
            port = match.group(3)
            if proto not in ["tcp", "udp"]:
                print(red("Incorrect protocol {0} for destination {1}. Skipped".format(proto, dst)), file=sys.stderr)
                continue
            else:
                new_content += actions[proto].format(destination=dst, host=host, port=port)
                content_colored += green("+ {0}".format(actions[proto].format(destination=dst, host=host, port=port)))
        else:
            print(red("Incorrect format for destination {0}. Skipped".format(dst)), file=sys.stderr)
            continue

    new_content = "if {0} then ".format(condition) + "{\n" + new_content
    content_colored = green("+ if {0} then ".format(condition) + "{\n") + content_colored

    if highload:
        new_content += "    stop\n}"
        content_colored += green("    stop\n}")
    else:
        new_content += "}"
        content_colored += green("}")

    return new_content, content_colored, True

@write_config('/etc/rsyslog.d/bash.conf', create_new=True)
def make_bash_log_config(content):
    line = 'local6.* /var/log/commands.log'
    if line in content:
        return content, '\n'.join(content), False
    new_content = line + '\n'
    colored_content = green('+ ' + line + '\n')
    return new_content, colored_content, True

@write_config('/etc/syslog.conf')
def make_syslogd_profile_config(destinations, content):
    content_colored = content
    siem_profile = '\n'.join([
        "*.info;local6.*;mail.none;lpr.none;news.none;uucp.none;cron.none    {0}".format(dst)
        for dst in destinations
    ])

    if siem_profile not in content:
        content += '\n' + siem_profile
        content_colored += '\n' + green(siem_profile)

    return content, content_colored

@write_config('/etc/bash.bashrc')
def make_bashrc_config(content):
    bash_command = r"""
export HISTCONTROL=
export PROMPT_COMMAND='
 RETRN_VAL=$?;
 eventID=$(date +%s%N | cut -b10-);
 current_user=$(whoami);
 if [ -n "$SUDO_USER" ]; then
 previous_user="$SUDO_USER";
 from_to_user_info="FROM_USER=\"$previous_user\" TO_USER=\"$current_user\"";
 else
 from_to_user_info="";
 fi;

 # Получаем последнюю команду, включая те, что начинаются с пробела
 command=$(HISTTIMEFORMAT= history 1 | sed "s/^[ ]*[0-9]\+[ ]*//");

 logger -p local6.debug "[BASH] eventID=[$eventID]: $from_to_user_info COMMAND=\"${command}\" RETRN_VAL=[$RETRN_VAL]"
'
"""

    for line in content:
        if 'PROMPT_COMMAND' in line and 'local6' in line:
            # Конфиг уже есть
            return content, "\n".join(content), False

    # Добавляем новый конфиг
    new_content = "\n" + bash_command.strip() + "\n"
    colored_content = green("+ " + bash_command.strip() + "\n")
    changed = True

    return "".join(content) + new_content, colored_content, changed

@write_config('/etc/logrotate.d/commands-log', create_new=True)
def make_logrotate_config(content):
    config_lines = [
        "/var/log/commands.log {",
        " daily",
        " dateext",
        " rotate 7",
        " missingok",
        " sharedscripts",
        " postrotate",
        " /usr/bin/systemctl kill -s HUP rsyslog.service >/dev/null 2>&1 || true",
        " endscript",
        "}"
    ]
    expected_line = config_lines[0]
    found = any(expected_line in line for line in content)

    if found:
        return content, "\n".join(content), False

    new_content = "\n" + "\n".join(config_lines) + "\n"
    colored_content = green("+ " + "\n+ ".join(config_lines)) + "\n"
    return new_content, colored_content, True

@write_config('/etc/systemd/journald.conf')
def make_journald_config(content: list):
    content_colored = ""
    new_content = ""
    changed = False

    settings_map = {
        'RateLimitBurst': '20000'
    }

    for line in content:
        found = False
        for key, value in settings_map.items():
            if re.search(r'^\s*{0}'.format(key), line, re.M | re.I):
                found = True
                if not re.search(r'^\s*{0}\s*=\s*{1}\s*$'.format(key, value), line, re.M | re.I):
                    new_content += "{0}={1}\n".format(key, value)
                    content_colored += red("- {0}\n".format(line))
                    content_colored += green("+ {0}={1}\n".format(key, value))
                    changed = True
                else:
                    new_content += "{0}\n".format(line)
                    content_colored += "{0}\n".format(line)
                settings_map[key] = "<is_used>"

        if not found:
            new_content += "{0}\n".format(line)
            content_colored += "{0}\n".format(line)

    for key, value in settings_map.items():
        if settings_map[key] != "<is_used>":
            new_content += "{0}={1}\n".format(key, value)
            content_colored += green("+ {0}={1}\n".format(key, value))
            changed = True

    return new_content, content_colored, changed


def detect_auditd_version():
    auditctl_v, output, error = run_command("auditctl -v", 0, "Detect auditd version", "DONE", "ERROR")

    if auditctl_v != 0:
        sys.exit(1)

    tmp = re.search(r'[\d.]+', output)

    if tmp:
        auditd_ver = tmp.group(0)
    else:
        print(red("Couldn't detect auditd version"), file=sys.stderr)
        sys.exit(1)

    return tuple(int(v) for v in auditd_ver.split('.'))


def check_syslog_installation(syslog_name):
    if syslog_name in ['rsyslog']:
        command_exists = bool(shutil.which('rsyslogd'))
        config_writable = os.access('/etc/rsyslog.conf', os.W_OK)
    elif syslog_name in ['syslogd']:
        command_exists = bool(shutil.which('syslogd'))
        config_writable = os.access('/etc/syslog.conf', os.W_OK)
    elif syslog_name in ['syslog-ng']:
        command_exists = bool(shutil.which('syslog-ng'))
        config_writable = os.access('/etc/syslog-ng/syslog-ng.conf', os.W_OK)
    else:
        command_exists = False
        config_writable = False

    if not command_exists:
        print(red("Error! Service {0} doesn't exist".format(syslog_name)), file=sys.stderr)
        sys.exit(1)

    if not config_writable:
        print(red("Error! {0} configuration file can't be written".format(syslog_name)), file=sys.stderr)
        sys.exit(1)


def backup_files_cp(files) -> list:
    backups = []
    files = list(set().union(*[glob(file) for file in files]))
    print(bold("\nOld files will be copied with suffix '{0}': ".format(BACKUP_SUFFIX)))

    try:
        for backup_file in files:
            backup_pair = (backup_file, backup_file + BACKUP_SUFFIX)
            shutil.copy2(*backup_pair)
            backups.append(backup_pair)
            if verbose and files:
                print("'{0}' -> '{1}'".format(*backup_pair))
    except OSError as e:
        print(red("\nCan't create backup file!"), file=sys.stderr)
        print("Error: {0}".format(e), file=sys.stderr)
        print(red("\nAbort!"), file=sys.stderr)
        sys.exit(1)

    return backups


def backup_files_mv(files) -> list:
    backups = []
    files = list(set().union(*[glob(file) for file in files]))
    print(bold("\nOld files will be moved with suffix '{0}': ".format(BACKUP_SUFFIX)))

    try:
        for backup_file in files:
            backup_pair = (backup_file, backup_file + BACKUP_SUFFIX)
            os.rename(*backup_pair)
            backups.append(backup_pair)
            if verbose and files:
                print("'{0}' -> '{1}'".format(*backup_pair))
    except OSError as e:
        print(red("\nCan't create backup file!"), file=sys.stderr)
        print(red("\nAbort!"), file=sys.stderr)
        sys.exit(1)

    return backups


def restore_files(backups):
    print(red("\nRevert changes:\n"), file=sys.stderr)
    for backup_pair in backups:
        os.rename(*tuple(reversed(backup_pair)))
        if verbose and backups:
            print("'{1}' -> '{0}'".format(*backup_pair))


def disable_systemd_audit_socket():
    commands = [
        {
            'command': 'systemctl stop systemd-journald-audit.socket',
            'target_code': 0,
            'msg': 'Stopping systemd-journald-audit.socket',
            'success': 'DONE',
            'failure': 'ERROR'
        },
        {
            'command': 'systemctl disable systemd-journald-audit.socket',
            'target_code': 0,
            'msg': 'Disabling systemd-journald-audit.socket',
            'success': 'DONE',
            'failure': 'ERROR'
        },
        {
            'command': 'systemctl mask systemd-journald-audit.socket',
            'target_code': 0,
            'msg': 'Masking systemd-journald-audit.socket',
            'success': 'DONE',
            'failure': 'ERROR'
        },
        {
            'command': 'systemctl is-active --quiet systemd-journald-audit.socket',
            'target_code': 3,
            'msg': 'System Journal Audit socket',
            'success': 'DISABLED',
            'failure': 'ENABLED'
        },
        {
            'command': 'systemctl restart systemd-journald.service',
            'target_code': 0,
            'msg': 'Restarting systemd-journald.service',
            'success': 'DONE',
            'failure': 'ERROR'
        },
        {
            'command': 'systemctl --no-pager is-active --quiet systemd-journald.service',
            'target_code': 0,
            'msg': 'System Journal service',
            'success': 'ENABLED',
            'failure': 'DISABLED'
        }
    ]

    for command in commands:
        cmd_status, _, _ = run_command(command['command'], command['target_code'], command['msg'], command['success'], command['failure'])

        if cmd_status != command['target_code']:
            print(red("Something went wrong. Skipping..."))
            return


def main():
    global verbose
    global confirm
    global highload

    argv = sys.argv[1:]

    if len(argv) == 0:
        print_help()
        sys.exit()

    confirm = True
    verbose = True
    highload = False
    restart_daemon = False

    rulefiles = [
        "/etc/audit/rules.d/{0}".format(DEFAULT_RULES_FILENAME)
    ]
    syslog_service = 'rsyslog'
    destinations = None

    for arg in argv:
        if arg in ['-h', '--help']:
            print_help()
            sys.exit(0)

        if arg == '--noconfirm':
            confirm = False

        if arg == '--quiet':
            verbose = False

        if arg == '--highload':
            highload = True

        if arg == '--restart':
            restart_daemon = True

        files_match = re.match(r'--files?=(\S+)', arg)
        syslog_service_match = re.match(r'--syslog_service=(\S+)', arg)
        dst_match = re.match(r'--dst=(\S+)', arg)

        if files_match:
            rulefiles = files_match.group(1).split(',')

        if syslog_service_match:
            syslog_service = syslog_service_match.group(1)

        if dst_match:
            destinations = dst_match.group(1).split(',')

    print(bold("=== POSITIVE TECHNOLOGIES LINUX AUDIT CONFIGURATION ==="))

    
    if syslog_service not in ['syslogd', 'rsyslog', 'syslog-ng']:
        print(red("{0} not supported".format(syslog_service)), file=sys.stderr)
        sys.exit(1)

    if not destinations:
        print(red("--dst: parameter not found"), file=sys.stderr)
        print_help()
        sys.exit(1)

    if os.getuid() != 0:
        print(red("Root privileges required!"), file=sys.stderr)
        sys.exit(1)

    if not shutil.which("auditctl"):
        print(red("auditctl not installed"), file=sys.stderr)
        sys.exit(1)

    auditd_version = detect_auditd_version()
    audispd_config_location = "/etc/audisp/plugins.d/syslog.conf"

    if auditd_version >= (3, 0):
        audispd_config_location = "/etc/audit/plugins.d/syslog.conf"

    if not os.path.exists(audispd_config_location):
        print(red("audispd-plugins not installed"), file=sys.stderr)
        sys.exit(1)

    check_syslog_installation(syslog_service)

    # Start configuration
    global files_for_backup_mv
    global files_for_backup_cp

    files_for_backup_mv = [
        "/etc/audit/audit.rules",
        "/etc/audit/rules.d/*.rules"
    ]

    files_for_backup_cp = [
        "/etc/audit/auditd.conf", audispd_config_location,
        "/etc/hosts",
        "/etc/rsyslog.conf", "/etc/rsyslog.d/10-siem.conf", "/etc/syslog.conf", "/etc/syslog-ng/conf.d/10-siem.conf",
        "/etc/systemd/journald.conf"
    ]

    backuped_mv = backup_files_mv(files_for_backup_mv)
    backuped_cp = backup_files_cp(files_for_backup_cp)

    try:
        if verbose:
            print(bold("\nWriting config files..."))
            if confirm:
                print(red("PLEASE READ CONFIG FILES CONTENT FIRST!"))

        rules = gen_auditd_rules(auditd_version)

        for rulefile in rulefiles:
            if os.path.exists(rulefile) and confirm:
                overwrite = input("File {0} exists. Overwrite? [y/N] ".format(rulefile)).strip() or 'n'
                if not overwrite.lower().startswith('y'):
                    print(red("Aborted"))
                    continue

            with open(rulefile, 'w') as fd:
                fd.write(rules)

            if verbose:
                print(bold("File written: {0}".format(rulefile)))

            auditctl_r, _, _ = run_command(
                "auditctl -R {0}".format(rulefile), 0,
                "\nApplying audit config file", "DONE", "ERROR"
            )

            if auditctl_r != 0:
                raise Exception

        make_auditd_config(auditd_version)
        make_audispd_config(filename=audispd_config_location)
        make_hosts_config()

        # Configuring System Journal Audit socket
        print(bold("\nConfiguring System Journal Audit socket..."))

        journald_service, _, _ = run_command(
            "systemctl is-active --quiet systemd-journald.service", 0,
            "System Journal service", "ENABLED", "DISABLED"
        )

        if journald_service == 0:
            audit_socket, _, _ = run_command(
                "systemctl is-active --quiet systemd-journald-audit.socket", 3,
                "System Journal Audit socket", "DISABLED", "ENABLED"
            )

            if audit_socket != 3:
                disable_systemd_audit_socket()

        # Configuring syslog
        if syslog_service in ['rsyslog']:
            make_rsyslog_config()
            if not os.path.exists('/etc/rsyslog.d/'):
                os.makedirs('/etc/rsyslog.d/')
            make_rsyslog_profile_config(destinations)
            make_bash_log_config()
            make_bashrc_config()
            make_logrotate_config()
            rsyslog_check, _, _ = run_command(
                "rsyslogd -f /etc/rsyslog.conf -N 1", 0,
                "\nRSyslog configuration file correctness", "OK", "ERROR"
            )

            if rsyslog_check != 0:
                raise Exception

        elif syslog_service in ['syslogd']:
            make_syslogd_profile_config(destinations)
        elif syslog_service in ['syslog-ng']:
            if not os.path.exists('/etc/syslog-ng/conf.d'):
                os.makedirs('/etc/syslog-ng/conf.d')
            make_syslogng_profile_config(destinations)


    except Exception as e:
        print(red("\nConfiguration error: {0}\nAbort!".format(e)), file=sys.stderr)
        restore_files(backuped_mv + backuped_cp)
        sys.exit(1)

    # Restarting daemons
    if restart_daemon:
        if verbose:
            print(bold("\nRestarting services..."))

        run_command("service auditd restart", 0, "Restart audit service", "DONE", "ERROR")
        run_command("service {0} restart".format(syslog_service), 0, "Restart syslog service", "DONE", "ERROR")
    # Restarting daemons
    if restart_daemon:
        if verbose:
            print(bold("\nRestarting services..."))
        run_command("service auditd restart", 0, "Restart audit service", "DONE", "ERROR")
        run_command("service {0} restart".format(syslog_service), 0, "Restart syslog service", "DONE", "ERROR")
    else:
        if verbose:
            print(bold("\nTo apply bash history logging, run:"))
            print("source /etc/bash.bashrc")
            print("systemctl restart rsyslog")

# Always suggest applying changes
#    run_command("source /etc/bash.bashrc", 0, "Applying bashrc changes", "DONE", "ERROR")
    run_command("bash -c 'source /etc/bash.bashrc'", 0, "Applying bashrc changes", "DONE", "ERROR")
    run_command("systemctl restart rsyslog", 0, "Restarting rsyslog", "DONE", "ERROR")
    print(green("\nCompleted!"))


if __name__ == '__main__':
    main()
