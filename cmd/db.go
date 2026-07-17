package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/huaritex/blackarch-cli/internal/store"
)

// dbFileName es el nombre del archivo SQLite dentro del directorio de
// configuración del usuario.
const dbFileName = "catalog.db"

// errCatalogNotSynced se retorna cuando un comando necesita el catálogo
// local pero todavía no se corrió `blackarch-cli update`.
var errCatalogNotSynced = errors.New("el catálogo todavía no fue sincronizado; corré \"blackarch-cli update\" primero")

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

	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil, errCatalogNotSynced
		}
		return nil, fmt.Errorf("acceder a la base de datos: %w", err)
	}

	db, err := store.Open(ctx, path)
	if err != nil {
		return nil, err
	}
	return db, nil
}

// openOrCreateDB abre la base de datos del catálogo, creando su directorio
// contenedor si todavía no existe. Pensado para el comando `update`, el
// único que debe poder inicializar la base desde cero.
func openOrCreateDB(ctx context.Context) (*store.DB, error) {
	path, err := dbPath()
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("crear directorio de configuración: %w", err)
	}

	db, err := store.Open(ctx, path)
	if err != nil {
		return nil, err
	}
	return db, nil
}
