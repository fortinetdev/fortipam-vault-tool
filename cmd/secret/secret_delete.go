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
	"fmt"
	"slices"
	"maps"
	"net/http"
	"encoding/json"

	"fvault/cmd/utility"

	"github.com/spf13/cobra"
)

func NewSecretDelete() *cobra.Command {
	secretDeleteCmd := &cobra.Command{
		Use:	"secret [path/id] [key] [flags]",
		Short:	"Delete a secret in FortiPAM",
		Long : 	"Delete a secret in FortiPAM\n" +
			"If keys are entered, then fpam will attempt to remove the key in the secret.\n", 
		Args: cobra.MinimumNArgs(1),
		Run: secretDeleteRun,
	}
	return secretDeleteCmd
}

func deleteField(sec_intf interface{}, args []string) (map[string]interface{}, error) {
	result := sec_intf.(map[string]interface{})["results"].([]interface{})[0].(map[string]interface{})
	fields := result["field"].([]interface{})
	args_map := make(map[string]int)
	var new_fields []interface{}
	new_fields_len := 0

	template := result["template"].(string)
	can_delete := template == "Key-Value Pairs"
	if !can_delete {
		return nil, fmt.Errorf("%s Failed: Cannot delete field in \"%s\" template",
				       cmdPrefix, template)
	}

	for _, k := range args {
		args_map[k]++
	}
	for _, v := range fields {
		field := v.(map[string]interface{})
		fld_name := field["name"].(string)
		if args_map[fld_name] > 0 {
			delete(args_map, fld_name)
			continue
		}
		new_fields = append(new_fields, v)
		new_fields_len ++
	}

	if len(args_map) != 0 {
		return nil, fmt.Errorf("%s Failed: Cannot not find field %v", 
					cmdPrefix, slices.Collect(maps.Keys(args_map)))
	}
	if new_fields_len == 0 {
		return nil, fmt.Errorf("%s Failed: Cannot delete all fields in a secret, " +
				        "use \"fpam delete secret [path/id]\" instead",
				        cmdPrefix)
	}
	result["field"] = new_fields
	delete(result, "invitation")

	if (result["inherit-permission"] == "enable") {
		delete(result, "user-permission")
		delete(result, "group-permission")
	}
	return result, nil
}

func secretDeleteRun(cmd *cobra.Command, args []string) {
	cmdPrefix = "Secret delete"
	cmd_utility.InitConfigFile()
	if !cmd_utility.ValidTokenStatus() {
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

	var sec_intf interface{}
	var sec_resp *http.Response
	var sec_err error
	if len(args) == 1 {
		_, sec_resp, sec_err = client.SecretdatabaseApi.CmdbSecretDatabaseIdDelete(auth, id, nil)
		if sec_resp == nil || sec_resp.StatusCode != 200 {
			err := cmd_utility.GetFailedMsg(sec_resp, sec_err, cmdPrefix)
			cmd.Printf("%s\n", err)
			return
		}
		cmd.Printf("Deleted secret id: %d\n",id)
	} else {
		var api_body interface{}
		sec_intf, sec_resp, sec_err = client.SecretdatabaseApi.CmdbSecretDatabaseIdGet(auth, id, nil)
		if sec_resp == nil || sec_resp.StatusCode != 200 {
			err_msg := cmd_utility.GetFailedMsg(sec_resp, sec_err, cmdPrefix)
			cmd.Println(err_msg)
			return
		}
		body, err := deleteField(sec_intf, args[1:])
		if err != nil {
			cmd.Println(err.Error())
			return
		}
		json_body, err := json.Marshal(body)
		if err != nil {
			cmd.Println(err.Error())
			return
		}
		err = json.Unmarshal(json_body, &api_body)
		if err != nil {
			cmd.Println(err.Error())
			return
		}
		sec_intf, sec_resp, sec_err = client.SecretdatabaseApi.CmdbSecretDatabaseIdPut(auth, api_body, id, nil)
		if sec_resp == nil || sec_resp.StatusCode != 200 {
			err_msg := cmd_utility.GetFailedMsg(sec_resp, sec_err, cmdPrefix)
			cmd.Println(err_msg)
			return
		}
		id = int32(sec_intf.(map[string]interface{})["mkey"].(float64))
		cmd.Printf("Credentials deleted in secret id: %d\n", id)
	}
}
