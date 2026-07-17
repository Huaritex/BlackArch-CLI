// Package playbook resuelve colecciones curadas de herramientas del
// catálogo organizadas por tarea (ej. auditoría WiFi, recon web), embebidas
// offline en el binario vía go:embed: no dependen de sincronizar nada
// adicional ni de red, igual que el resto de la CLI.
//
// Un Playbook referencia herramientas del catálogo por nombre; Resolve las
// cruza contra store para traer sus metadatos reales. Una herramienta
// referenciada que ya no esté en el catálogo local (por ejemplo, si
// BlackArch la renombró o discontinuó) se marca InCatalog=false en vez de
// romper la resolución de todo el playbook.
package playbook
