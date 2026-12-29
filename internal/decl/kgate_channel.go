package decl

// kgate_channel.go — контракты эпохального канала учётки (шов F1,
// ADR-0006 Phase 1): KgateUserName, KgateKeyMarker, KgateChannelArtifacts
// перенесены из internal/deploy (setup_revision.go:57-105, selfkey.go:37-40)
// без изменения значений. Потребители: deploy (пишет канал) и клиентский
// doctor У9 (читает признаки происхождения) — раньше второй требовал
// client→deploy импорт; теперь обе стороны сходятся на этом едином
// авторитете. Значения — канон продакшена; deploy-шов kgateKeysFile
// (var для тестов ротации) инициализируется отсюда.

const (
	// KgateUserName — SSH-логин клиента; демон остаётся root (ревизия 26.12).
	KgateUserName = "kgate"
	// KgateKeyMarker — маркер-комментарий строки kgate в authorized_keys (Д2:
	// монопольный маркер; удаление маркированной строки = самодостаточный
	// откат, отдельный бэкап-файл отвергнут альтернативами ADR).
	KgateKeyMarker = "kgate-managed"
	// KgateSSHDInitPath — init-скрипт автостарта канала (root-owned 0755:
	// исполняемость — его функция; kgate-запись всё равно невозможна).
	KgateSSHDInitPath = "/opt/etc/init.d/S45sshd-kgate"
	// KgateSSHDConfigPath — конфиг выделенного openssh-инстанса :2222
	// (kgate-скоп: recovery восстанавливает его, владельческий
	// /opt/etc/ssh/sshd_config не трогается никогда).
	KgateSSHDConfigPath = "/opt/etc/kgate/sshd_config_kgate"
	// KgateKeysFile — ключи канала учётки: ROOT-OWNED (расщепление владения:
	// украденный клиентский ключ не может дописать/стереть файл — ротация
	// дешевле, residual ревизии).
	KgateKeysFile = "/opt/etc/kgate/kgate_authorized_keys"
)

// KgateChannelArtifacts — ФАКТИЧЕСКИЕ признаки эпохального канала учётки
// (router-путь setup/deploy: выделенный sshd :2222 и его конфиг). doctor У9
// различает по ним происхождение установки (E4-F5b, KN-1810 ipk-поле
// 28.12): ipk-происхождение не создаёт ни одного артефакта, и отсутствие
// учётки там — НЕ дефект; любой живой артефакт при пропавшей учётке —
// эпоха с реальной потерей (FAIL с recovery-подсказкой). kgate_authorized_keys
// — третий артефакт (KgateKeysFile), включён в список.
func KgateChannelArtifacts() []string {
	return []string{KgateSSHDInitPath, KgateSSHDConfigPath, KgateKeysFile}
}
