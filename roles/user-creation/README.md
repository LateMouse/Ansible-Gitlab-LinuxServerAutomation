# Роль: user_creation

[TOC]

Роль предназначена для создания массового локальных служебных пользователей.

## Описание переменных и работа с ролью:
Переменные необходимые для работы роли расположены в директории задачи **user-creation/defaults/main.yaml**.

| Переменная | Описание  |
|-----------|-----------|
| username | Имя создаваемого пользователя |
| user_password | Пароль пользователя, передается в виде secret проекта (см. ниже) |
| user_groups | Массив дополнительных групп для пользователя (например, sudo, adm) | 

## Алгоритм работы с задачей:

### 1. Заполняем поля username и user_groups
В влучае, если пользователю требуется единственная группа, то значение пишется напротив ключа:

**user-creation/defaults/main.yaml** :
```
---
username: cheburator
user_password: "{{ lookup('env', 'USER_PASSWORD') }}"
user_groups: sudo
```

В случае, если требуется присвоить пользователю несколько групп, в таком случае используем следующую конструкцию:

**user-creation/defaults/main.yaml** :
```
---
username: cheburator
user_password: "{{ lookup('env', 'USER_PASSWORD') }}"
user_groups:
  - sudo
  - adm
```

### 2. Добавляем пароль в secret проекта:
В проекте переходим **Settings** -> **CI/CD** -> **Variables**

![alt text](img/add-secret.png "Add Secret")

В раскрывшемся разделе переходим в **Project variables**, и редактируем ключ **USER_PASSWORD** (в случае если его нет - создаем его), <br>
:exclamation: :exclamation: :exclamation: где в поле **Value** необходимо указать пароль пользователя :exclamation: :exclamation: :exclamation:

![alt text](img/user-creation-passwd-secret.png "Add Password Secret")

### 3. Запуск pipeline CI/CD
См. README.md в корне проекта

## Совместимость
Роль тестировалась на:
- Debian (buster, bullseye)
- Ubuntu (focal, jammy)