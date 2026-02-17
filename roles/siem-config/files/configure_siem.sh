#!/bin/bash

# Проверка прав root
if [ "$EUID" -ne 0 ]; then
  echo "Пожалуйста, запустите скрипт от имени root"
  exit 1
fi

# === Добавление в /etc/bash.bashrc ===
BASHRC_FILE="/etc/bash.bashrc"
HIST_CONTENT='export HISTCONTROL='
PROMPT_COMMAND_CONTENT="export PROMPT_COMMAND='
 RETRN_VAL=\$?;
 eventID=\$(date +%s%N | cut -b10-);
 current_user=\$(whoami);
 if [ -n \"\$SUDO_USER\" ]; then
 previous_user=\"\$SUDO_USER\";
 from_to_user_info=\"FROM_USER=\\\"\$previous_user\\\" TO_USER=\\\"\$current_user\\\"\";
 else
 from_to_user_info=\"\";
 fi;

 command=\$(HISTTIMEFORMAT= history 1 | sed \"s/^[ ]*[0-9]\+[ ]*//\");

 logger -p local6.debug \"[BASH] eventID=[\$eventID]: \$from_to_user_info COMMAND=\\\"\${command}\\\" RETRN_VAL=[\$RETRN_VAL]\"
'"

if ! grep -qF "$HIST_CONTENT" "$BASHRC_FILE"; then
  echo "$HIST_CONTENT" >> "$BASHRC_FILE"
fi

if ! grep -qF 'export PROMPT_COMMAND' "$BASHRC_FILE"; then
  echo "$PROMPT_COMMAND_CONTENT" >> "$BASHRC_FILE"
fi

# === Запись в /etc/logrotate.d/commands-log ===
LOGROTATE_FILE="/etc/logrotate.d/commands-log"
LOGROTATE_CONTENT='/var/log/commands.log {
 daily
 dateext
 rotate 7
 missingok
 sharedscripts
 postrotate
 /usr/bin/systemctl kill -s HUP rsyslog.service >/dev/null 2>&1 || true
 endscript
}'

echo "$LOGROTATE_CONTENT" > "$LOGROTATE_FILE"

# === Запись в /etc/rsyslog.d/bash.conf ===
RSYSLOG_FILE="/etc/rsyslog.d/bash.conf"
RSYSLOG_CONTENT='local6.* /var/log/commands.log'

echo "$RSYSLOG_CONTENT" > "$RSYSLOG_FILE"

# === Перезагрузка сервисов ===
source /etc/bash.bashrc
systemctl restart rsyslog

echo "Настройка завершена!"