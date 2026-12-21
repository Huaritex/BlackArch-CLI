# Primer flujo para archivos locales

1. **Definir** una operación de solo lectura para PCAP clásico y PCAPNG con previsualización, resumen en texto y JSON.
2. **Implementar** un lector secuencial con memoria acotada para contar paquetes, tamaños, tiempos y protocolos básicos por cabecera.
3. **Verificar** con capturas sintéticas y un recorrido CLI, incluyendo rechazo de entradas inválidas.

```sh
blackarch-cli workflow pcap-summary captura.pcap --dry-run
blackarch-cli workflow pcap-summary captura.pcap
blackarch-cli workflow pcap-summary captura.pcap --json | jq '.protocols'
```

El lector admite PCAP clásico 2.4 y PCAPNG de versión mayor 1. En PCAPNG
procesa bloques de paquete mejorado, simple y heredado, y reinicia las
interfaces al cambiar de sección. Los paquetes simples cuentan como registros
sin hora. En PCAPNG `--dry-run` valida la primera cabecera de sección. El
resumen completo incluye los tipos de enlace declarados por las interfaces.

Clasifica cabeceras Ethernet, VLAN, RAW IPv4/IPv6, Linux SLL y SLL2. Recorre
extensiones IPv6 dentro de un prefijo de 512 bytes y deja explícitos los casos
en los que la cabecera está incompleta o el protocolo no se clasifica. ESP se
identifica por su cabecera. El flujo no analiza el contenido cifrado ni
reensambla fragmentos. Lee de forma secuencial, valida la longitud de los
bloques y mantiene un máximo de 4.096 interfaces por sección.


Referencia de formato. [IETF, PCAP Capture File Format](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/) · [IETF, PCAPNG Capture File Format](https://www.ietf.org/ietf-ftp/internet-drafts/draft-ietf-opsawg-pcapng-06.html)


El JSON de un resumen reciente incluye `coverage`, con soporte del tipo de
enlace, paquetes clasificados y sin clasificar, y los motivos de exclusión.
Los conteos por protocolo son clasificaciones por cabecera. Los totales
incluyen todos los registros. Los resúmenes históricos sin el campo se pueden
seguir consultando e indican que la cobertura no quedó registrada.
