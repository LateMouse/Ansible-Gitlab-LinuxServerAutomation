SYSCALL_LIST = [
	'capset', 'setxattr', 'lsetxattr', 'fsetxattr', 
	'settimeofday', 'adjtimex', 'clock_settime', 
	'socket', 'connect', 'accept4', 'accept', 'listen',
	'execve', 'execveat', 'ptrace',
	'setuid', 'setgid', 'setreuid', 'setregid', 'setresuid', 'setresgid'
]

EXCLUDES = {
	'vmtoolsd': SYSCALL_LIST,
	'haproxy': SYSCALL_LIST,
	'cron': SYSCALL_LIST,
	'systemd-timesyncd': SYSCALL_LIST,
	'systemd-logind': SYSCALL_LIST,
	'zabbix_agentd': ['socket', 'connect', 'accept4', 'open', 'openat'],
	'ps': ['open', 'openat'],
	'find': ['open', 'openat'],
	'top': ['open', 'openat'],
	'htop': ['open', 'openat']
}