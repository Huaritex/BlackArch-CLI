package cmd

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

const quickstartGuide = `1. Explorá el catálogo sin conexión

   Si el catálogo está vacío, cargá los seis ejemplos locales.
   blackarch-cli update --starter

   Abrí la TUI. Usá / para buscar y ? para ver los atajos.
   blackarch-cli browse --offline

   Si querés descargar el catálogo completo, corré blackarch-cli update.

2. Reconocé un paquete truncado

   Leé y verificá la receta con su captura sintética.
   blackarch-cli recipes show pcap-snaplen
   blackarch-cli recipes verify pcap-snaplen

   El archivo guardó 42 de los 82 bytes del paquete. Los campos fuera
   de los 42 bytes capturados quedan fuera de lo que podés comprobar.

3. Consultá la evidencia y recuperá la cita

   Corré estos comandos desde un directorio nuevo y escribible.
   printf '%s\n' '{"version":1,"targets":["192.0.2.0/24"]}' > scope.json
   blackarch-cli engagement init ./lab --scope scope.json --authorization 'Ejercicio local con datos sintéticos'
   blackarch-cli recipes sample pcap-snaplen captura.pcap
   blackarch-cli workflow pcap-summary captura.pcap --engagement ./lab
   blackarch-cli workflow history ask truncamiento --engagement ./lab

   Copiá el identificador que aparece junto a «referencia» en la respuesta.
   Reemplazá ID_DE_LA_CITA para abrir el resumen y cotejar el SHA256.
   blackarch-cli workflow history show ID_DE_LA_CITA --engagement ./lab
`

func init() {
	rootCmd.AddCommand(&cobra.Command{
		Use:   "quickstart",
		Short: "Guía de primer uso offline, desde el catálogo hasta una cita de evidencia",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if jsonOutput {
				return fmt.Errorf("quickstart es una guía de texto y no admite --json")
			}
			_, err := io.WriteString(cmd.OutOrStdout(), quickstartGuide)
			return err
		},
	})
}
