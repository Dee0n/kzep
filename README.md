# kzep

[English](README.en.md)

kzep подписывает и проверяет ЭЦП НУЦ РК на Windows. Это одна небольшая программа на C#, которая работает поверх библиотек KalkanCrypt из SDK НУЦ РК. Её запускают из любой учётной системы командой с двумя файлами: в первом запрос, во второй kzep пишет результат в JSON.

Программа появилась в 1С:Документообороте, где пользователи работают в тонком клиенте на терминальном сервере. NCALayer там неудобен: он рассчитан на браузер и на одного пользователя на компьютере и слушает один порт 13579. kzep запускается в сеансе пользователя только на время подписи и сразу закрывается, поэтому пользователи одного сервера подписывают независимо друг от друга.

![Окно подписи](docs/sign-ui.png)

Своей криптографии в kzep нет. Ключ открывает, данные подписывает и подписи проверяет KalkanCrypt из SDK НУЦ РК, который вы получаете у НУЦ сами. kzep показывает окно, передаёт вызовы библиотеке и записывает результат.

## Чем отличается от NCALayer

NCALayer работает постоянно и принимает команды от сайтов по WebSocket. kzep запускается программой, которой нужна подпись, показывает окно выбора ключа и завершается. Сайты на NCALayer с kzep работать не будут, это инструмент для настольных и серверных программ: 1С, скрипты, свои приложения.

Что есть в kzep:

- окно выбора ключа: файл .p12, а также Казтокен, удостоверение личности, eToken, JaCarta и aKey, если их видит Kalkan;
- список ключей в хранилище с владельцем, организацией, ролью и сроком; ключи AUTH, просроченные, чужой организации и физических лиц показываются серыми и не подписывают;
- подпись CMS detached с сертификатом и меткой времени НУЦ РК, без метки, если служба времени недоступна (об этом сообщается в результате);
- проверка CMS и XMLDSig, сведения о сертификате, статус по OCSP;
- ГОСТ 34.10-2015 (ключи GOST512) и RSA.

Пароль и путь к ключу не покидают процесс kzep. В реестр (HKCU\Software\kzep) записывается только последняя папка с ключом. Журнал шагов подписи без пароля пишется в %TEMP%\kzep_sign.log.

## Требования

- Windows 10 или новее, 64-разрядная, в том числе Windows Server с удалёнными рабочими столами.
- .NET Framework 4.x, он есть в Windows.
- SDK НУЦ РК. Библиотеки SDK и сертификаты НУЦ в репозиторий не входят: распространять их может только НУЦ РК.

## SDK НУЦ РК

SDK выдаёт НУЦ РК по запросу на sdk.pki.gov.kz. Из него рядом с kzep.exe нужно положить три файла:

| Файл | Где взять | Зачем |
|---|---|---|
| KalkanCrypt64.dll | библиотека KalkanCrypt для C, x64 (в SDK называется KalkanCrypt.dll, переименуйте) | проверка подписей и сертификатов |
| KalkanCryptCOM.dll | компонент KalkanCryptCOM, x64, версия 3.0 или новее | подпись, в том числе ключами ГОСТ 2015 |
| Interop.KalkanCryptCOMLib.dll | сборка-обёртка для .NET из примеров SDK | связь kzep с KalkanCryptCOM |

Если обёртки в вашем SDK нет, её делает tlbimp из Windows SDK:

```bat
tlbimp KalkanCryptCOM.dll /out:Interop.KalkanCryptCOMLib.dll /namespace:KalkanCryptCOMLib /machine:X64
```

KalkanCryptCOM регистрировать в системе не нужно. kzep находит его рядом с собой по манифесту, поэтому установка не требует прав администратора.

Если KalkanCryptCOM.dll рядом нет, kzep подписывает через KalkanCrypt64.dll. Старые версии этой библиотеки ключи ГОСТ 2015 не подписывают.

Сертификаты НУЦ РК скачивает скрипт:

```powershell
powershell -ExecutionPolicy Bypass -File get-certs.ps1
```

Он кладёт их в certs\gost и certs\rsa. Файлы, имя которых начинается с root, считаются корневыми, остальные промежуточными.

## Сборка

```bat
build.cmd
```

Скрипт собирает kzep.exe компилятором csc из .NET Framework, Visual Studio не нужна. Перед сборкой рядом должен лежать Interop.KalkanCryptCOMLib.dll. Если рядом лежат kzep.ico и logo_white.png (знак белым на прозрачном фоне, 80×80), они попадут в программу как иконка и знак в шапке окна.

Готовая папка выглядит так:

```
kzep\
  kzep.exe
  KalkanCrypt64.dll
  KalkanCryptCOM.dll
  Interop.KalkanCryptCOMLib.dll
  certs\gost\root_gost_2022.cer, nca_gost_2022.cer
  certs\rsa\root_rsa_2020.cer, nca_rsa_2022.cer
```

## Команды

```
kzep sign-ui <request.json> <result.json>
kzep verify-cms <data|-> <signature.cms> <result.json>
kzep verify-xml <signature.xml> <result.json> [data]
kzep cert <certificate.cer> <result.json>
kzep help
kzep version
```

Код выхода всегда 0, кроме неверных аргументов. Успех смотрите в поле ok результата, ошибку в поле error, ход работы в log.

### sign-ui

Запрос ([examples/request.json](examples/request.json)):

```json
{
  "files": ["C:\\Temp\\kzep\\contract.pdf"],
  "title": "Договор поставки № 12 от 06.11.2026",
  "caption": "Подписание ЭЦП",
  "signer": "Иванов Иван Иванович",
  "bin": "123456789012"
}
```

Обязательно только files. title показывается в шапке окна, caption в заголовке. Если указан bin, подписать можно только ключом этой организации. Если указан signer, kzep предупреждает, когда фамилия и имя в ключе не совпадают с ним, но подписать не мешает.

Результат: `{"ok":true,"signatures":["base64 CMS", ...]}`, по подписи на каждый файл в том же порядке. При отмене `{"ok":false,"cancel":true}`. Если служба времени не ответила, подпись создаётся без метки, а причина приходит в поле tsaError.

### verify-cms

```bat
kzep verify-cms contract.pdf contract.pdf.cms result.json
kzep verify-cms - signed.cms result.json
```

Второй вариант для подписи, внутри которой лежат сами данные. В результате ([examples/result-verify.json](examples/result-verify.json)) mathOk говорит о целостности подписи, ocspOk о статусе сертификата на момент проверки, signTime о времени из метки, в cert сведения о владельце.

### verify-xml и cert

verify-xml проверяет XMLDSig. Если передать третьим аргументом данные, а в XML они лежат в элементе Base64, kzep сверит их и вернёт dataMatch. cert выдаёт сведения о сертификате и его статус по OCSP.

### Тестовый УЦ

Адреса служб меняют переменные окружения KZEP_TSA_URL (по умолчанию http://tsp.pki.gov.kz:80) и KZEP_OCSP_URL (по умолчанию http://ocsp.pki.gov.kz).

## Вызов из PowerShell

kzep.exe оконное приложение, поэтому его ждут через Start-Process -Wait. Полный пример с сохранением .cms и проверкой: [examples/sign.ps1](examples/sign.ps1).

```powershell
Start-Process C:\kzep\kzep.exe -ArgumentList 'sign-ui', 'C:\Temp\request.json', 'C:\Temp\result.json' -Wait
$result = Get-Content C:\Temp\result.json -Raw -Encoding UTF8 | ConvertFrom-Json
```

## Вызов из 1С

В тонком клиенте данные пишутся во временные файлы, kzep запускается через ЗапуститьПриложениеАсинх с ожиданием, подписи читаются из result.json. Готовая функция: [examples/sign-1c.bsl](examples/sign-1c.bsl). Проверку подписей удобно делать на сервере 1С той же программой, командой verify-cms.

## Ограничения

- Только Windows x64.
- Подпись только CMS. XML подписать kzep не умеет, только проверить.
- Нет WebSocket, как у NCALayer, сайты с kzep не работают.
- Проверено на файлах ключей .p12. Работа с токенами и удостоверением личности зависит от их драйверов и версии Kalkan.
- Kalkan держит в памяти один набор корневых сертификатов, поэтому kzep сам выбирает набор ГОСТ или RSA по алгоритму подписи.

## Лицензия

Код kzep распространяется по лицензии MIT, см. [LICENSE](LICENSE). На библиотеки KalkanCrypt, KalkanCryptCOM и сертификаты НУЦ РК она не распространяется, их условия задаёт НУЦ РК.
