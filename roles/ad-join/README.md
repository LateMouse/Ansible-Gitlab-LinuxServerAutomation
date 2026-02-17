# Роль: ad-join

[TOC]

Роль предназначена для интеграции систем на базе Debian в домен Active Directory.

## Описание переменных:
Переменные необходимые для работы роли расположены в директории задачи **ad-join/defaults/main.yaml**.

| Переменная | Описание  |
|-----------|-----------|
| ad_domain | DNS-имя домена Active Directory. Используется для обнарудения домена посредством realm, указания домена в SSSD и сопоставления DNS <-> Kerberos realm |
| ad_realm | Kerberos Realm (ВСЕГДА В ВЕРХНЕМ РЕГИСТРЕ). Предназначени для аутентификации, получение тикетов и привязки KDC домена |
| ad_admin_user | Пользователь AD с правами добавления компьютеров в домен. Берется из переменной окружения (Variables) GitLab - DOMAIN_ADMIN_USER |
| ad_admin_password | Пароль пользователя AD с правами добавления компьютеров в домен. Берется из переменной окружения (Variables) GitLab - DOMAIN_ADMIN_PASSWORD|
| ad_computer_ou | OU, в которую будет помещен компьютерный объект AD. |
| kerberos_ticket_lifetime | Время жизни Kerberos-тикета. Определяет как долго пользователь остается аутентифицированным и частоту обновления тикетов. |
| kerberos_forwardable | Разрешает пересылку Kerberos-тикета. Нужен для ssh с Kerberos и hop-аутентификации. |
| sssd_default_shell | Shell по умолчанию для AD-пользователей. |
| sssd_homedir | Шаблон домашнего каталога.Автоматически формирует: /home/__<username>__ |
| sssd_use_fqdn | Использовать ли полные имена пользователей. Пример: true: user; false: user@example.by |
| sssd_access_provider | Механизм контроля доступа. По умолчанию SSSD будет использовать AD-группы, AD-политику доступа (можно заменить на simple, ldap, permit и пр.). |
| packages_ad_deb | Список пакетов необходимые для работы роли. |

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
Из ключевых параметров задачи следует обратить внимание на fqdn домена и путь регистрации машин в OU, в частности за которые отвечают следующие переменные:
- **ad_domain**
- **ad_realm**
- **ad_computer_ou**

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

## Ошибки в ходе выполнение playbook:
### Task: Join to Active Directory
#### Couldn't join realm: Failed to join the domain. Password for [MASKED]@<domain>

Указан неверный пароль пользователя AD с правами добавления компьютеров в домен.
Требуется ввести корректный пароль в переменную среды **DOMAIN_ADMIN_PASSWORD**

![alt text](img/add-secret.png "Add Secret") <br>

![alt text](img/ad-join-creation-variables.png "Add variables")

#### Couldn't join realm: Insufficient permissions to join the domain
Возможные причины:
- Пользователь не имеет прав на добавление компьютеров в домен
- У учетной записи пользователя, от имени которой выполняется операция подключение к домену, стоит запрет интерактивного входа.

### Task: Precheck - Test kerberos authentication
#### kinit: Cannot find KDC for realm "<DOMAIN>" while getting initial credentials
- У учетной записи пользователя, от имени которой выполняется операция подключение к домену, стоит запрет интерактивного входа.
- Неверно указан логин или пароль пользователя домена
Требуется ввести корректный логин и пароль в переменную среды **DOMAIN_ADMIN_PASSWORD** и **DOMAIN_ADMIN_USER**

![alt text](img/add-secret.png "Add Secret") <br>

![alt text](img/ad-join-creation-variables.png "Add variables")

## Совместимость
Роль тестировалась на:
- Debian (buster, bullseye)
- Ubuntu (focal, jammy)


