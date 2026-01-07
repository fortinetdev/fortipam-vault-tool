/*
Copyright © 2025 Tianlei Wang @Fortinet

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/
package cmd

import (
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var verbose bool
var cmdPrefix = ""

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the RootCmd.
func Execute(rootCmd *cobra.Command) {
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
	
}

func NewRoot() *cobra.Command {
	root := &cobra.Command{
		Use:	"fvault",
		Short:	"FortiPAM resources management CLI tool",
		Long:	`fvault is a CLI tool for managing resources in a FortiPAM server.`,
	}
	cobra.OnInitialize(initConfig)
	root.Root().CompletionOptions.DisableDefaultCmd = true

	root.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "verbose trace")
	viper.BindPFlag("verbose", root.PersistentFlags().Lookup("verbose"))
	return root
}

// initConfig reads in ENV variables if set.
func initConfig() {
	viper.SetConfigName(".fpam_config")
	viper.SetConfigType("yaml")
	viper.AddConfigPath(".")
}
