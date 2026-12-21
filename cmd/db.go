package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/huaritex/blackarch-cli/internal/store"
)

// dbFileName es el nombre del archivo SQLite dentro del directorio de
// configuración del usuario.
const dbFileName = "catalog.db"

// errCatalogNotSynced se retorna cuando un comando necesita el catálogo
// local pero todavía no se corrió `blackarch-cli update`.
var errCatalogNotSynced = errors.New("el catálogo está vacío. Corré \"blackarch-cli update --starter\" sin conexión o \"blackarch-cli update\" para descargarlo. Guía de primer uso: \"blackarch-cli quickstart\"")

// dbPath resuelve la ruta al archivo SQLite del catálogo dentro del
// directorio de configuración del usuario (os.UserConfigDir()).
func dbPath() (string, error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("obtener directorio de configuración: %w", err)
	}
	return filepath.Join(configDir, "blackarch-cli", dbFileName), nil
}

// openExistingDB abre la base de datos del catálogo solo si ya fue
// sincronizada previamente. Si el archivo no existe todavía, devuelve
// errCatalogNotSynced en lugar de crear una base vacía.
func openExistingDB(ctx context.Context) (*store.DB, error) {
	path, err := dbPath()
	if err != nil {
		return nil, err
	}

	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return nil, errCatalogNotSynced
		}
		return nil, fmt.Errorf("acceder a la base de datos: %w", err)
	}

	if err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}

	db, err := store.Open(ctx, path)
	if err != nil {
		return nil, err
	}

	// Un archivo existente sin catálogo (p. ej. primera sync fallida) no es
	// un catálogo válido.
	synced, err := db.IsSynced(ctx)
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if !synced {
		return nil, errors.Join(errCatalogNotSynced, db.Close())
	}
	// Migración suave: base con filas pero sin marca de sincronización.
	if marked, err := db.HasSyncMarker(ctx); err == nil && !marked {
		legacyMarkerWarning.Do(func() {
			fmt.Fprintln(os.Stderr, "Aviso: catálogo sin marcador de sincronización; ejecuta \"blackarch-cli update\".")
		})
	}
	if starter, err := db.IsStarterCatalog(ctx); err == nil && starter {
		starterCatalogWarning.Do(func() {
			fmt.Fprintln(os.Stderr, "Aviso: estás usando el catálogo inicial offline. Usá blackarch-cli update para sincronizarlo.")
		})
	}
	return db, nil
}

var starterCatalogWarning sync.Once
var legacyMarkerWarning sync.Once

// closeDB cierra db y propaga el error de Close (p. ej. fallo al endurecer
// permisos) sin pisar un error previo. Uso: defer closeDB(db, &err) con err
// como resultado nombrado.
func closeDB(db *store.DB, errp *error) {
	if closeErr := db.Close(); closeErr != nil {
		*errp = errors.Join(*errp, closeErr)
	}
}

// ensurePrivateDir crea el directorio de la base con 0700 y lo endurece si
// ya existía con permisos más amplios (instalaciones previas con 0755).
func ensurePrivateDir(dir string) error {
	if err := requireRealDir(dir, true); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("crear directorio de configuración: %w", err)
	}
	if err := requireRealDir(dir, false); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("restringir permisos del directorio de configuración: %w", err)
	}
	return nil
}

// requireRealDir rechaza que dir sea un symlink u otro archivo no directorio
// (os.Chmod seguiría el enlace). Si allowMissing, la ausencia es válida.
func requireRealDir(dir string, allowMissing bool) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		if allowMissing && os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("inspeccionar directorio de configuración: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("el directorio de configuración %s no es un directorio real (symlink o archivo)", dir)
	}
	return nil
}

// openOrCreateDB abre la base de datos del catálogo, creando su directorio
// contenedor si todavía no existe. Pensado para el comando `update`, el
// único que debe poder inicializar la base desde cero.
func openOrCreateDB(ctx context.Context) (*store.DB, error) {
	path, err := dbPath()
	if err != nil {
		return nil, err
	}

	if err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}

	db, err := store.Open(ctx, path)
	if err != nil {
		return nil, err
	}
	return db, nil
}
