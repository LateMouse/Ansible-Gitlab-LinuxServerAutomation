# Роль: ad-leave

[TOC]

Данная Ansible‑роль предназначена для вывода Linux‑хоста из домена Active Directory. Роль автоматизирует процесс выхода из домена, очистку Kerberos‑артефактов и удаление конфигураций SSSD.

## Описание переменных:
### Переменные
| Переменная | Описание |
|-----------|-----------|
| ad_admin_user | Пользователь AD с правами удаления компьютеров из домена. Берется из переменной окружения (Variables) GitLab - DOMAIN_ADMIN_USER |
| ad_admin_password | Пароль пользователя AD с правами удаления компьютеров из домена. Берется из переменной окружения (Variables) GitLab - DOMAIN_ADMIN_PASSWORD|
| ad_realm | Kerberos Realm (ВСЕГДА В ВЕРХНЕМ РЕГИСТРЕ). |
| ad_leave_remove_computer | bool - Удалять объект компьютера из AD	(true) |
| ad_leave_cleanup_sssd | bool - Останавливать SSSD и удалять его конфигурацию (true) |


### Логика работы роли:
- Проверяет, состоит ли хост в домене
- Выполняет выход из домена командой realm leave
- (опционально) При включенной опции ad_leave_remove_computer используется ключ --remove
- Уничтожает Kerberos‑тикеты (kdestroy)
- (опционально) Останавливает сервис sssd
- Удаляет файл Kerberos‑keytab (/etc/krb5.keytab)
- (опционально) Удаляет конфигурацию SSSD (/etc/sssd/sssd.conf)

## Алгоритм работы с задачей:
### 1. Сетевые требования:

| Порт | Протокол | Назначение | Описание |
|------|----------|------------|----------|
| 53 | TCP/UDP | Linux host → DNS серверы AD (обычно Domain Controllers) | AD полностью зависит от DNS. Без SRV-записей realm/Kerberos не работают. Используются: realm, Kerberos, LDAP SRV-записи, SSSD |
| 88 | TCP/UDP | Linux host → Domain Controllers | Получение TGT и аутентификация пользователей. Используется: kinit, realm join |
| 389 | TCP/UDP | Linux host → Domain Controllers | Поиск объектов AD, чтение OU, пользователей, групп. Используется: realm, SSSD |
| 135 | TCP | Linux host → Domain Controllers | RPC Cоздание computer object и регистрация в домене.Используется: realm join, adcli|
| 1024-65535 | TCP | Linux host → Domain Controllers | RPC Cоздание computer object и регистрация в домене.Используется: realm join, adcli|
| 464 | TCP/UDP | Linux host → Domain Controllers | Смена пароля AD-пользователем Linux |
| 123 | UDP | Linux host → NTP | Kerberos не работает, если разница времени > 5 минут |

### 2. Заполняем (изменяем) поля задачи:
Из ключевых параметров задачи следует обратить внимание на fqdn домена, в частности за которые отвечает следующая переменные:
- **ad_realm**

### 2. Добавляем пользователя и пароль в secret проекта:
В проекте переходим **Settings** -> **CI/CD** -> **Variables**

![alt text](img/add-secret.png "Add Secret")

В раскрывшемся разделе переходим в **Project variables**, и редактируем ключи **DOMAIN_ADMIN_USER** и **DOMAIN_ADMIN_PASSWORD** (в случае если его нет - создаем их), <br>
где:  <br>
**DOMAIN_ADMIN_USER** - Пользователь AD с правами добавления компьютеров в домен. <br>
**DOMAIN_ADMIN_PASSWORD** - Пароль пользователя AD с правами добавления компьютеров в домен.

![alt text](img/ad-join-creation-variables.png "Add variables")

### 3. Запуск pipeline CI/CD
См. README.md в корне проекта

## Совместимость
Роль тестировалась на:
- Debian (buster, bullseye)
- Ubuntu (focal, jammy)


