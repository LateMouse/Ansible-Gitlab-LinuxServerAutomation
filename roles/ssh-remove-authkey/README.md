# Роль: ansible-remove-ssh-keys

Роль предназначена для автоматического поиска всех пользователей на сервере (директории в `/home`), проверки наличия у них файла `~/.ssh/authorized_keys` и удаления конкретных SSH-ключей из этих файлов.

## Описание переменных и работа с ролью:

| Переменная | Описание  |
|-----------|-----------|
| ssh_keys_to_remove | Список SSH ключей, которые нужно удалить у пользователей. |

## Справочная информация:
### Описание работы роли:
| № | Название задачи | Описание задачи |
|-----------|-----------|-----------|
| 1 | Find all user directories in /home | Получаем список всех подкаталогов первого уровня в /home. Модуль find возвращает структуру с ключом files, содержащим список объектов с метаданными (включая path). Результат сохраняется в переменную user_dirs. |
| 2 | Check if authorized_keys file exists for each user | Для каждой найденной директории (/home/<username>) определяем, существует ли файл /home/username/.ssh/authorized_keys. loop проходит по каждому элементу user_dirs.files. Результаты сохраняются в stat_results, где stat_results.results - список результатов, соответствующих по порядку списку user_dirs.files |
| 3 | Remove keys from authorized_keys for users with existing file | Удаление указанных SSH ключей. (user_dir, stat_result) создается по одному элементу на каждый ключ из ssh_keys_to_remove (/default/main.yaml). То есть если есть 2 пользователя в /home и 3 ключа, то получится 6 итераций поиска и удаления.  |

## Алгоритм работы с задачей:
### 1. Заполняем поле ssh_keys_to_remove
В влучае, если требуется удаление единственного ключа, перменные должны иметь следующий вид:

**ssh-remove-authkey/defaults/main.yaml** :
```
---
ssh_keys_to_remove:
  - "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyN.............2qEnR44K4ml4SwXy4KECtEY1FdrXF0= Some.User@iqdata.by"
```

В случае, если требуется удалить несколько ключей, в таком случае используем следующую конструкцию:

**ssh-remove-authkey/defaults/main.yaml** :
```
---
ssh_keys_to_remove:
  - "ssh-ed25519 AAAAC3NzaC1lZ.......b5XJb8ca3gd0rWYtgHE3Eb2 email1@example.com"
  - "ssh-ed25519 AAAAC3NzaC1l................wLROeroqqIRWi4a email2@example.com"
  - "ssh-ed25519 AAAA.arOZ5...........G6hnUZhmimysE72QobKBwj email3@example.com"
  - "ecdsa-sha2-nistp256 AAA.....................ю.22QobKBwj email4@example.com"
```
### 2. Запуск pipeline CI/CD
См. README.md в корне проекта

## Совместимость
Роль тестировалась на:
- Debian (buster, bullseye)
- Ubuntu (focal, jammy)