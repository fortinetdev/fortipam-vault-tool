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
	"fmt"
	"os"
	"strconv"
	"time"

	fpam_go "fvault/api"
	cmd_utility "fvault/cmd/utility"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var long_note string = `Setting up FortiPAM authentication. 
If no flags are given, the current authentication setting will be listed

AES-256 encryption for access token can be enabled by setting up environment variable "FPAM_AES",
AES-256 requires a key of length 32. If the variable length is less than 32, then padding will added.
If variable length is greater than 32, then it will be truncated.
`

func NewLogin() *cobra.Command {
	loginCmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticating to FortiPAM",
		Long:  long_note,
		Args:  cobra.NoArgs,
		Run:   loginRun,
	}
	login_flags := []cmd_utility.FpamFlags{
		{Name: "method", Short_name: "m",
			Usage:       "Authentication method. Supports api-key and jwt",
			Ftype:       cmd_utility.StringType,
			Default_val: "api-key",
		},
		{Name: "skip-ssl", Short_name: "s",
			Usage:       "Skip SSL verification",
			Ftype:       cmd_utility.BoolType,
			Default_val: "false",
		},
		{
			Name: "access-token", Short_name: "t",
			Usage:       "API token or JWT",
			Ftype:       cmd_utility.StringType,
			Default_val: "",
		},
		{
			Name: "address", Short_name: "a",
			Usage:       "FortiPAM address",
			Ftype:       cmd_utility.StringType,
			Default_val: "",
		},
	}
	cmd_utility.AddFlags(loginCmd, login_flags)
	return loginCmd
}

func authJWT(in string) error {
	jwt := in
	body := fpam_go.Body6{
		Jwt: jwt,
	}
	client, _ := cmd_utility.NewFpamApiClient()

	intf, resp, err_msg := client.AuthJwtApi.AuthJwtLoginPost(nil, body)
	if resp == nil || resp.StatusCode != 200 {
		err := cmd_utility.GetFailedMsg(resp, err_msg, cmdPrefix)
		return fmt.Errorf(err)
	}

	json_resp := intf.(map[string]interface{})
	token := json_resp["access-token"].(string)
	expiry := int64(json_resp["expiry"].(float64))
	user := json_resp["user"].(string)

	do_enc := loginNewTokenEnc(token)
	if do_enc < 0 {
		return nil
	} else if do_enc == 0 {
		viper.Set("access-token", token)
	}

	viper.Set("expiry", expiry)
	viper.Set("username", user)
	role, ok := json_resp["profile"]
	if ok {
		viper.Set("role", role)
	} else {
		viper.Set("role", "")
	}
	viper.WriteConfigAs(".fpam_config") //update the flags if set

	return nil
}

func ValidJWT(token string) bool {
	return token[0:6] == "pamjwt"
}

func authVerifyJWT() error {
	cipher := os.Getenv("FPAM_AES")
	token := viper.Get("access-token").(string)
	cipher_len := len(cipher)

	if cipher_len > 0 {
		cipher = cmd_utility.FixCipherLen(cipher, cipher_len)
		token = cmd_utility.Decrypt(token, cipher)
		if !ValidJWT(token) {
			err := fmt.Errorf("Invalid JWT, re-authentication required")
			return err
		}
	} else {
		if !ValidJWT(token) {
			err := fmt.Errorf("Invalid JWT, re-authentication required")
			return err
		}
	}
	return nil
}

func authVerifyCall(in string) error {
	if in != "" {
		do_enc := loginNewTokenEnc(in)
		if do_enc < 0 {
			return nil
		}
	}
	client, auth := cmd_utility.NewFpamApiClient()
	if auth == nil {
		return nil
	}
	intf, resp, err_msg := client.WebUiStateApi.MonitorWebUiStateGet(auth)
	if intf == nil || resp == nil || resp.StatusCode != 200 {
		err := cmd_utility.GetFailedMsg(resp, err_msg, cmdPrefix)
		return fmt.Errorf(err)
	}

	json_resp := intf.(map[string]interface{})
	admin_obj := json_resp["results"].(map[string]interface{})["admin"].(map[string]interface{})
	usr_name := admin_obj["login_name"].(string)
	role := admin_obj["profile"].(map[string]interface{})["name"].(string)

	viper.Set("username", usr_name)
	viper.Set("expiry", -1)
	viper.Set("role", role)
	viper.WriteConfigAs(".fpam_config") //update the flags if set

	return nil
}

func getExpiry() string {
	exp := int64(viper.GetInt("expiry"))

	if exp == -1 {
		return "∞"
	} else {
		tm := time.Unix(exp, 0).UTC()
		now := time.Now().UTC()
		diff := int(tm.Sub(now).Seconds())
		if diff > 0 {
			mins := int(diff / 60)
			secs := diff % 60
			inner := strconv.Itoa(mins) + " minutes " + strconv.Itoa(secs) + " seconds"
			return "\033[33m" + inner + "\033[0m"
		} else {
			return "\033[33m" + "expired" + "\033[0m"
		}
	}
}

func validMethod(method string) bool {
	valid_list := []string{"jwt", "api-key"}
	length := 2
	for i := 0; i < length; i++ {
		if method == valid_list[i] {
			return true
		}
	}
	return false
}

func loginNewTokenEnc(in string) int {
	cipher := os.Getenv("FPAM_AES")
	cipher_len := len(cipher)
	if cipher_len > 0 {
		cipher := cmd_utility.FixCipherLen(cipher, cipher_len)
		enc := cmd_utility.Encrypt(in, cipher)
		viper.Set("access-token", enc)
		return 1
	}

	return 0
}

func loginRun(cmd *cobra.Command, args []string) {
	cmdPrefix = "Authentication"
	in := viper.Get("access-token").(string)
	cmd_utility.ReadConfigFile()
	token := viper.Get("access-token").(string)
	if viper.Get("address") == "" || (token == "" && in == "") {
		err := fmt.Errorf("Authentication information incomplete." +
			" Use -h to see flag details")
		cmd.Println(err.Error())
		return
	}
	method := viper.GetString("method")
	if !validMethod(method) {
		err := fmt.Errorf("Unknown authentication method")
		cmd.Println(err.Error())
		return
	}
	if method == "jwt" && in != "" {
		err := authJWT(in)
		if err != nil {
			cmd.Println(err.Error())
			return
		}
	} else if method == "api-key" {
		err := authVerifyCall(in)
		if err != nil {
			cmd.Println(err.Error())
			return
		}
	} else if method == "jwt" {
		err := authVerifyJWT()
		if err != nil {
			cmd.Println(err.Error())
			return
		}
	}

	if cmd_utility.TokenExpired() {
		err := fmt.Errorf("Token has expired, please re-authenticate")
		cmd.Println(err.Error())
		return
	}
	cmd.Printf("Authentication successful\n")
	cmd.Printf("Hello \033[32m%s\033[0m, Welcome!\n"+
		"    Key Type        %s\n"+
		"    Role            %s\n"+
		"    Expiration      %s\n",
		viper.GetString("username"), method, viper.GetString("role"), getExpiry())
}
