# Патчи tachyon-core

Патчи `tachyon-core-desktop.patch`, `pure-rust-wintun.patch` и `wintun-active-routes.patch` вместе со встроенным драйвером `wintun_driver` полностью интегрированы в `tachyon-core` начиная с версии `v0.6.6`.

- `wintun-driver-install-fix.patch` — передаёт исходный каталог драйвера (`SPOST_PATH`) в `SetupCopyOEMInfW` и добавляет fallback через `pnputil.exe /add-driver ... /install` при восстановлении удалённого драйвера Wintun.

Любые новые файлы `*.patch`, добавленные в этот каталог при необходимости, применяются сборочным workflow `.github/workflows/build-desktop.yml` со строгой проверкой `git apply --check`.
