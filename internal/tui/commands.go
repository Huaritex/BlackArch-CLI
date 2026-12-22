package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/huaritex/blackarch-cli/internal/assist"
	"github.com/huaritex/blackarch-cli/internal/docs"
	"github.com/huaritex/blackarch-cli/internal/install"
	"github.com/huaritex/blackarch-cli/internal/playbook"
	"github.com/huaritex/blackarch-cli/internal/render"
	"github.com/huaritex/blackarch-cli/internal/store"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
	"github.com/huaritex/blackarch-cli/internal/translate"
)

// loadCategoriesCmd carga el listado de categorías del catálogo de forma
// asíncrona.
func loadCategoriesCmd(ctx context.Context, db *store.DB) tea.Cmd {
	return func() tea.Msg {
		categories, err := db.ListCategories(ctx)
		return categoriesLoadedMsg{categories: categories, err: err}
	}
}

// loadFavoritesCmd carga el conjunto de herramientas favoritas de forma
// asíncrona.
func loadFavoritesCmd(ctx context.Context, db *store.DB) tea.Cmd {
	return func() tea.Msg {
		names, err := db.ListFavorites(ctx)
		return favoritesLoadedMsg{names: names, err: err}
	}
}

// loadToolsCmd puebla el panel central: si query está vacío lista todas las
// herramientas de category; si no, filtra vía el índice FTS5 dentro de esa
// categoría. Se dispara en cada cambio de categoría o de texto de filtro.
func loadToolsCmd(ctx context.Context, db *store.DB, category, query string) tea.Cmd {
	return func() tea.Msg {
		var tools []store.Tool
		var err error

		if strings.TrimSpace(query) == "" {
			tools, err = db.ListToolsByCategory(ctx, category)
		} else {
			tools, err = db.Search(ctx, query, category)
		}

		return toolsLoadedMsg{tools: tools, err: err}
	}
}

// loadDocCmd resuelve la documentación de tool (man/help/readme/generada por
// IA/fallback), la traduce a lang si hace falta y la renderiza a width
// columnas con Glamour. Corre en background para no bloquear la UI; el
// resultado llega como docLoadedMsg.
func loadDocCmd(ctx context.Context, db *store.DB, tool store.Tool, lang string, width int) tea.Cmd {
	return func() tea.Msg {
		doc, err := docs.Resolve(ctx, db, tool)
		if err != nil {
			return docLoadedMsg{err: fmt.Errorf("resolver documentación de %q: %w", tool.Name, err)}
		}

		content := doc.Content
		translated := false
		warning := ""

		if doc.Source != docs.SourceAIGenerated && doc.Language != "" && doc.Language != lang {
			if translatedText, terr := translate.Translate(ctx, doc.Content, lang); terr != nil {
				warning = textsafe.Sanitize(terr.Error())
			} else {
				content = translatedText
				translated = true
			}
		}

		// La traducción (API/cache) es texto externo: sanear antes de glamour.
		content = textsafe.Sanitize(content)
		rendered, err := render.Markdown(content, width)
		if err != nil {
			return docLoadedMsg{err: fmt.Errorf("renderizar manual de %q: %w", tool.Name, err)}
		}

		return docLoadedMsg{body: rendered, source: doc.Source, translated: translated, warning: warning}
	}
}

// loadSearchHistoryCmd carga las últimas queries de búsqueda registradas,
// usadas para las sugerencias de autocompletado en el filtro del panel
// central.
func loadSearchHistoryCmd(ctx context.Context, db *store.DB) tea.Cmd {
	return func() tea.Msg {
		queries, err := db.ListSearchHistory(ctx, searchHistoryLimit)
		return searchHistoryLoadedMsg{queries: queries, err: err}
	}
}

// startInstallCmd yields the terminal to sudo/pacman, preserving their prompts.
func startInstallCmd(ctx context.Context, names []string) tea.Cmd {
	process, err := (install.Pacman{}).InstallCommand(ctx, names)
	if err != nil {
		return func() tea.Msg { return installDoneMsg{err: err} }
	}
	// Se registra al ejecutar el comando, no al construirlo. La confirmación
	// fue una tecla en la TUI, y Bubble Tea entrega la terminal como stdin.
	return func() tea.Msg {
		finish, err := install.BeginAudit(names, install.ConfirmInteractive, "tui")
		if err != nil {
			return installDoneMsg{err: err}
		}
		return tea.ExecProcess(process, func(err error) tea.Msg {
			return installDoneMsg{err: errors.Join(err, finish(err))}
		})()
	}
}

// askCmd resuelve una consulta en lenguaje natural de forma asíncrona (ver
// assist.Recommend), para no bloquear la UI mientras espera a OpenRouter.
func askCmd(ctx context.Context, db *store.DB, query string) tea.Cmd {
	return func() tea.Msg {
		var failure error
		r := &assist.Recommender{DB: db, Chat: translate.New(db).Chat, OnFallback: func(cause error) { failure = cause }}
		results, fromAI, err := r.Recommend(ctx, query)
		msg := askResultMsg{results: results, fromAI: fromAI, err: err}
		if failure != nil {
			msg.aiFailure = textsafe.Sanitize(failure.Error())
		}
		return msg
	}
}

// loadPlaybooksCmd carga (parsea) el listado de playbooks embebidos de forma
// asíncrona, siguiendo la misma convención que el resto de las cargas
// iniciales (loadCategoriesCmd, loadFavoritesCmd) aunque acá no haya red ni
// disco de por medio: playbook.All() solo parsea JSON embebido en el
// binario.
func loadPlaybooksCmd() tea.Cmd {
	return func() tea.Msg {
		all, err := playbook.All()
		return playbooksLoadedMsg{playbooks: all, err: err}
	}
}

// resolvePlaybookCmd cruza los pasos de p contra el catálogo local de forma
// asíncrona (ver playbook.Playbook.Resolve).
func resolvePlaybookCmd(ctx context.Context, db *store.DB, p playbook.Playbook) tea.Cmd {
	return func() tea.Msg {
		steps, err := p.Resolve(ctx, db)
		return playbookResolvedMsg{steps: steps, err: err}
	}
}
