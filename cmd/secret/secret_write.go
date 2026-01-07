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
	"net/http"
	"encoding/json"
	"context"

	"fvault/cmd/root"
	"fvault/cmd/utility"
	"fvault/api"

	"github.com/antihax/optional"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var long_write_note string = `Add/Update a secret in FortiPAM
Secret must use kv pairs argument or flags to provide update information

fvault write secret [path/id] [kv pairs]:
	KV paris should be in the format of key=value
	Values will be auto generated if they are not specified (e.g. key=)
	Note auto value generator only works if field is a Password type
	A maximum field size can be added to a secret is 50
	Add secret with kv pairs will use "Key-Value Pairs" template and inherit the folder's permission

fvault write secret -i [filename]:
	JSON file must contain "id" and "name", for all the required keys/fields please refer to https://fndn.fortinet.net/index.php?/fortiapi/3047-fortipam/4874/3047/secret
	Incompatible with [path/id] [kv pairs] usage
`

func NewSecretWrite() *cobra.Command {
	secretWriteCmd := &cobra.Command{
		Use:	"secret [path/id] [kv pairs] [flags]",
		Short:	"Add/Update a secret in FortiPAM",
		Long:	long_write_note,
		Args:	cmd.WriteArgs,
		Run:	secretWriteRun,
	}
	return secretWriteCmd
}

func generatePwd(client *fpam_go.APIClient, auth context.Context, template string) (string, error) {
	var opt fpam_go.SecretPasswordGenerateApiInternalSecretGenPwdGetOpts
	opt.Vdom = optional.NewInterface([]string{"root"})
	pwd_intf, pwd_resp, pwd_err := client.SecretPasswordGenerateApi.InternalSecretGenPwdGet(auth, template, &opt)
	if pwd_resp == nil || pwd_resp.StatusCode != 200 {
		err_msg := cmd_utility.GetFailedMsg(pwd_resp, pwd_err, cmdPrefix)
		return "", fmt.Errorf(err_msg)
	}
	val := pwd_intf.(map[string]interface{})["password"].(string)
	return val, nil
}

func getSecretPostBody(client *fpam_go.APIClient, auth context.Context,
	               folder_id int32, secret_name string, args []string) (interface{}, error) {
	var fields []fpam_go.CmdbsecretdatabaseField

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "" {
			continue
		}
		key, val, err := SplitFieldArg(arg)
		if err != nil {
			return nil, err
		}
		if (val == "") {
			val, err = generatePwd(client, auth, "Key-Value Pairs")
			if err != nil {
				return nil, err
			}
		}
		field := fpam_go.CmdbsecretdatabaseField{}
		field.Name = key
		field.Value = val
		fields = append(fields, field)
	}

	post_body := &fpam_go.Body1{
		Id:                0,
		Name:              secret_name,
		InheritPermission: "enable",
		Folder:            folder_id,
		Template:          "Key-Value Pairs",
		Field:             fields,
	}
	var ret_body interface{}
	ret_body = &post_body
	return ret_body, nil
}

func updateField(client *fpam_go.APIClient, auth context.Context,
		 sec_intf interface{}, args []string) (map[string]interface{}, error) {
	var new_fields []interface{}
	var err error
	new_fields_len := 0
	update := make(map[string]interface{})
	update_len := 0
	result := sec_intf.(map[string]interface{})["results"].([]interface{})[0].(map[string]interface{})
	fields := result["field"].([]interface{})
	for i := 0; i < len(args); i ++ {
		arg := args[i]
		if arg == "" {
			continue
		}
		key, val, err := SplitFieldArg(arg)
		if err != nil {
			return nil, err
		} 
		update[key] = val
		update_len ++
	}

	template := result["template"].(string)
	can_add := template == "Key-Value Pairs"

	//Update old vals
	for _, v := range fields {
		field := v.(map[string]interface{})
		fld_name := field["name"].(string)
		fld_val := field["value"].(string)
		fld_type := field["type"].(string)
		parsed_map := make(map[string]interface{})
		parsed_map["name"] = fld_name
		update_val := update[fld_name]
		if update_val != nil {
			if update_val == "" {
				if fld_type != "password" {
					return nil, fmt.Errorf("Cannot generate a password for non-password field: %s", fld_name)
				}
				update_val, err = generatePwd(client, auth, template)
				if err != nil {
					return nil, err
				}
			}
			parsed_map["value"] = update_val
			delete(update, fld_name)
			update_len --
		} else {
			parsed_map["value"] = fld_val
		}
		new_fields = append(new_fields, parsed_map)
		new_fields_len ++
	}
	
	if (update_len > 0 && !can_add) {
		return nil, fmt.Errorf("%s Failed: Cannot add new field to \"%s\" template",
				       cmdPrefix, template)
	}
	//Add remaining new vals
	for new_key, new_val := range update {
		parsed_map := make(map[string]interface{})
		parsed_map["name"] = new_key
		if (new_val == "") {
			new_val, err = generatePwd(client, auth, template)
			if err != nil {
				return nil, err
			}
		}
		parsed_map["value"] = new_val
		new_fields = append(new_fields, parsed_map)
		new_fields_len ++
	}

	if (new_fields_len > 50) {
		return nil, fmt.Errorf("%s Failed: Exceeded maximum field size 50",
				       cmdPrefix, template)
	}
	result["field"] = new_fields
	delete(result, "invitation")

	if (result["inherit-permission"] == "enable") {
		delete(result, "user-permission")
		delete(result, "group-permission")
	}
	return result, nil
}

func secretWriteRun(cmd *cobra.Command, args []string) {
	cmdPrefix = "Secret write"
	cmd_utility.InitConfigFile()
	if !cmd_utility.ValidTokenStatus() {
		return
	}

	var id int32 = 0
	var is_id bool = false
	is_update := true
	json_file := viper.GetString("input")
	var api_body interface{}
	var body map[string]interface{}
	var sec_intf interface{}
	var sec_resp *http.Response
	var sec_err error
	var err error
	var field []string
	client, auth := cmd_utility.NewFpamApiClient()
	
	if auth == nil {
		return
	}

	if json_file != "" {
		api_body, err = cmd_utility.UnmarshalJsonFile(json_file)
		body = api_body.(map[string]interface{})
		if err != nil {
			cmd.Println(err.Error())
			return
		}
		//add some simple body checks here
		if body["id"] == nil {
			cmd.Println("Invalid JSON body: cannot find secret id\n")
			return
		} else if body["name"] == nil {
			cmd.Println("Invalid JSON body: cannot find secret name")
			return
		}
		id = int32(body["id"].(float64))
		is_id = true
	} else {
		field = args[1:]
		if (len(field) == 0) {
			err := fmt.Errorf("No update information provided, please use -h to see available flags\n" +
					  "To view available fields, please use \"fpam read secret [path/id]\"")
			cmd.Println(err.Error())
			return
		}
		id, is_id, _ = GetSecId(client, auth, args[0])
	}

	if (id > 0) {
		sec_intf, sec_resp, sec_err = client.SecretdatabaseApi.CmdbSecretDatabaseIdGet(auth, id, nil)
		if sec_resp == nil || sec_resp.StatusCode != 200 {
			is_update = false
		}
	} else {
		is_update = false
	}

	if is_update {
		if json_file == "" {
			body, err = updateField(client, auth, sec_intf, field)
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
		}
		_, sec_resp, sec_err = client.SecretdatabaseApi.CmdbSecretDatabaseIdPut(auth, api_body, id, nil)
		if sec_resp == nil || sec_resp.StatusCode != 200 {
			err_msg := cmd_utility.GetFailedMsg(sec_resp, sec_err, cmdPrefix)
			cmd.Println(err_msg)
			return
		}
		cmd.Printf("Updated secret id: %d\n", id)
	} else {
		sec_name := ""
		if json_file == "" {
			if is_id {
				cmd.Printf("%s Failed: Cannot create a new secret without folder info, please use path instead of id\n",
					   cmdPrefix)
				return
			}
			secret, folder := cmd_utility.SplitPath(args[0])
			folder_id, err := cmd_utility.GetId(*client, auth, folder, "folder")
			if err != nil {
				cmd.Println(err.Error())
				return
			}
			api_body, err = getSecretPostBody(client, auth, folder_id, secret, field)
			if err != nil {
				cmd.Println(err.Error())
				return
			}
			sec_name = secret
		} else {
			sec_name = body["name"].(string)
		}

		sec_intf, sec_resp, sec_err = client.SecretdatabaseApi.CmdbSecretDatabasePost(auth, api_body, nil)
		if sec_resp == nil || sec_resp.StatusCode != 200 {
			err_msg := cmd_utility.GetFailedMsg(sec_resp, sec_err, cmdPrefix)
			cmd.Println(err_msg)
			return
		}
		id = int32(sec_intf.(map[string]interface{})["mkey"].(float64))
		cmd.Printf("Added \"%s\"	secret id: %d\n",
			   sec_name, id)
	}
}
