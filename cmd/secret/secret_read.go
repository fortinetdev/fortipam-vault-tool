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
package secret_cmd

import (
	"os"

	fpam_go "fvault/api"
	cmd_utility "fvault/cmd/utility"

	"github.com/antihax/optional"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var long_read_note string = `Retrieve a secret in FortiPAM
Use -v flag to see unfiltered response

If -k flag is not supplied, all available field key will be shown. 
Secret target information will also be shown if it has been setup.
-o flag will only store available fields keys in this case.
`

func validEncode(encode string) bool {
	valid_list := []string{"base64", ""}
	length := 2
	for i := 0; i < length; i++ {
		if encode == valid_list[i] {
			return true
		}
	}
	return false
}

func NewSecretRead() *cobra.Command {
	secretReadCmd := &cobra.Command{
		Use:   "secret [path/id] [flags]",
		Short: "Retrieve a secret in FortiPAM\n",
		Long:  long_read_note,
		Args:  cobra.ExactArgs(1),
		Run:   secretReadRun,
	}
	read_flags := []cmd_utility.FpamFlags{
		{
			Name: "key", Short_name: "k",
			Usage:       "key of a specific field",
			Ftype:       cmd_utility.StringType,
			Default_val: "",
		},
		{
			Name: "encode", Short_name: "e",
			Usage:       "Encode the secret value. Currently support base64",
			Ftype:       cmd_utility.StringType,
			Default_val: "",
		},
	}
	cmd_utility.AddFlags(secretReadCmd, read_flags)
	return secretReadCmd

}

func secretTargetParse(buf map[string]interface{}, target map[string]interface{}) {
	if target == nil {
		return
	}

	url := target["url"]
	if url != nil && url != "" {
		buf["Url"] = url
	}
	domain := target["domain"]
	if domain != nil && domain != "" {
		buf["Domain"] = domain
	}
	address := target["address"]
	if address != nil && address != "" {
		buf["Address"] = address
	}
}

func secretReadRespParse(cmd *cobra.Command, resp map[string]interface{}, key string) {
	fname := viper.GetString("output")

	if viper.GetBool("verbose") && key == "" {
		if fname == "" {
			resp_str := cmd_utility.Json2String(resp)
			cmd.Println(resp_str)
		} else {
			jsonString := cmd_utility.Map2Json(resp)
			err := os.WriteFile(fname, jsonString, 0660)
			if err != nil {
				panic(err.Error())
			}
		}
	} else {
		result := resp["results"].([]interface{})[0].(map[string]interface{})
		fields := result["field"].([]interface{})
		parsed_field := make(map[string]interface{})
		parsed_target := make(map[string]interface{})
		for _, v := range fields {
			field := v.(map[string]interface{})
			fld_name := field["name"].(string)
			fld_val := field["value"].(string)
			parsed_field[fld_name] = fld_val
		}
		target := result["target-info"].(map[string]interface{})
		secretTargetParse(parsed_target, target)

		if key != "" {
			val := parsed_field[key]
			if val == nil || val == "" {
				cmd.Printf("Secret does not contain field (%s)\n", key)
			} else if val == "ENC XXXX" {
				cmd.Printf("User does not have permission to view field (%s)\n", key)
			} else {
				if fname == "" {
					cmd.Printf("%s\n", val)
				} else {
					err := os.WriteFile(fname, []byte(val.(string)), 0660)
					if err != nil {
						panic(err.Error())
					}
				}
			}

		} else {
			fields_str := ""
			for key, _ := range parsed_field {
				fields_str += key + "\n"
			}
			if fname == "" {
				if len(parsed_target) > 0 {
					cmd.Println("-----------")
					cmd.Println("Target Info")
					cmd.Println("-----------")
					for key, val := range parsed_target {
						cmd.Printf("%s:    %s\n", key, val)
					}
					cmd.Println()
				}
				cmd.Println("----------------")
				cmd.Println("Available fields")
				cmd.Println("----------------")
				cmd.Printf(fields_str)
			} else {
				err := os.WriteFile(fname, []byte(fields_str), 0660)
				if err != nil {
					panic(err.Error())
				}
			}
		}
	}
}

func secretReadRun(cmd *cobra.Command, args []string) {
	cmdPrefix = "Secret read"
	cmd_utility.InitConfigFile()
	if !cmd_utility.ValidTokenStatus() {
		return
	}

	encode := viper.GetString("encode")
	if !validEncode(encode) {
		cmd.Println("Unknown encoding type. Supported encoding: base64.")
		return
	}
	client, auth := cmd_utility.NewFpamApiClient()
	if auth == nil {
		return
	}

	id, _, err := GetSecId(client, auth, args[0])
	if err != nil {
		cmd.Println(err.Error())
		return
	}
	field_key := viper.GetString("key")
	var opt fpam_go.SecretdatabaseApiCmdbSecretDatabaseIdGetOpts
	if encode != "" {
		opt.SecretEncoding = optional.NewString(encode)
	}

	sec_intf, sec_resp, sec_err := client.SecretdatabaseApi.CmdbSecretDatabaseIdGet(auth, id, &opt)
	if sec_resp == nil || sec_resp.StatusCode != 200 {
		err := cmd_utility.GetFailedMsg(sec_resp, sec_err, cmdPrefix)
		cmd.Printf("%s\n", err)
		return
	}

	secretReadRespParse(cmd, sec_intf.(map[string]interface{}), field_key)
}
