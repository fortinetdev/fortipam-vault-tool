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
package cmd_utility

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"fvault/api"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

const (
	IntType = iota
	StringType
	BoolType
)

type FpamFlags struct {
	Name        string
	Short_name  string
	Usage       string
	Ftype       int
	Default_val string
}

var allowed_obj = []string{
	"secret",
	"folder",
}
var allowed_obj_len = 2

func AddFlags(cmd *cobra.Command, flags []FpamFlags) {
	for _, flag := range flags {
		switch flag.Ftype {
		case StringType:
			cmd.Flags().StringP(flag.Name, flag.Short_name, flag.Default_val, flag.Usage)
		case IntType:
			int_val, err := strconv.Atoi(flag.Default_val)
			if err != nil {
				fmt.Printf("Failed to parse int value")
				panic(err)
			}
			cmd.Flags().IntP(flag.Name, flag.Short_name, int_val, flag.Usage)
		case BoolType:
			bool_val := flag.Default_val[0] == 't'
			cmd.Flags().BoolP(flag.Name, flag.Short_name, bool_val, flag.Usage)
		default:
			fmt.Printf("Skipping %v, unknown flag type", flag.Name)
		}
		viper.BindPFlag(flag.Name, cmd.Flags().Lookup(flag.Name))
	}
}

func ValidResource(op string) bool {
	for i := 0; i < allowed_obj_len; i++ {
		if op == allowed_obj[i] {
			return true
		}
	}
	return false
}

func Resources2Str() string {
	ret := "Valid resource:\n"
	for i := 0; i < allowed_obj_len; i++ {
		ret += "    " + allowed_obj[i] + "\n"
	}
	return ret
}

func Map2Json(resp map[string]interface{}) []byte {
	jsonString, err := json.MarshalIndent(resp, "", "    ")
	if err != nil {
		return []byte{}
	} else {
		return jsonString
	}
}

func Json2String(resp map[string]interface{}) string {
	jsonString := string(Map2Json(resp))
	if jsonString == "" {
		return fmt.Sprintf("%v", resp)
	} else {
		return string(jsonString)
	}
}

func ReadConfigFile() {
	//Get default values when user didn't set
	verbose := viper.GetBool("verbose")
	key := viper.GetString("key")
	output := viper.GetString("output")
	field := viper.GetString("field")
	json_file := viper.GetString("input")
	encoding := viper.GetString("encode")

	viper.SetConfigName(".fpam_config")
	viper.SetConfigType("json")
	viper.AddConfigPath(".")
	viper.ReadInConfig() // Find and read the config file if exist

	//Always use default vals if not set
	viper.Set("verbose", verbose)
	viper.Set("key", key)
	viper.Set("output", output)
	viper.Set("field", field)
	viper.Set("input", json_file)
	viper.Set("encode", encoding)
}

func InitConfigFile() {
	ReadConfigFile()
	viper.WriteConfigAs(".fpam_config") //update the flags if set
}

func ValidTokenStatus() bool {
	if viper.Get("address") == "" || viper.Get("access-token") == "" {
		err := fmt.Errorf("Authentication has not been set up, please use \"fpam login\"")
		fmt.Println(err.Error())
		return false
	}
	if TokenExpired() {
		err := fmt.Errorf("Token has expired, please re-authenticate")
		fmt.Println(err.Error())
		return false
	}
	return true
}

func TokenExpired() bool {
	expire := int64(viper.GetInt("expiry"))
	if expire < 0 {
		return false
	}
	now := time.Now().UTC().Unix()
	return now >= expire
}

func GetFailedMsg(resp *http.Response, err_msg error, prefix string) string {
	err := ""

	if viper.GetBool("verbose") && resp != nil {
		body_str := ""
		var body interface{}

		if _, ok := err_msg.(fpam_go.GenericSwaggerError); !ok {
			return fmt.Sprintf("%s Error : Error casting failed, got %T\n", prefix, err_msg)
		}
		json_err := json.Unmarshal(err_msg.(fpam_go.GenericSwaggerError).Body(), &body)
		if json_err != nil {
			body_str = string(err_msg.(fpam_go.GenericSwaggerError).Body())
		} else {
			json_body, json_err := json.MarshalIndent(body, "", "    ")
			if json_err != nil {
				body_str = string(err_msg.(fpam_go.GenericSwaggerError).Body())
			} else {
				body_str = string(json_body)
			}
		}
		err = fmt.Sprintf("%s Failed : %v\nHeader:%v\nBody: %s",
			prefix, err_msg.Error(), resp,
			body_str)
	} else {
		err = fmt.Sprintf("%s Error : %v", prefix, err_msg.Error())
	}
	return err
}

func SplitPath(path string) (string, string) {
	prefix := ""
	name := ""

	parts := strings.Split(path, "/")
	length := len(parts)
	for i := 0; i < length-1; i++ {
		if parts[i] != "" {
			prefix += parts[i] + "/"
		}
	}
	name += parts[length-1]

	return name, prefix
}

func UnmarshalJsonFile(file string) (interface{}, error) {
	var body interface{}
	var err error
	json_data, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	byte_val, _ := ioutil.ReadAll(json_data)
	err = json.Unmarshal([]byte(byte_val), &body)
	if err != nil {
		return nil, err
	}
	return body, nil
}

func GetId(client fpam_go.APIClient, auth context.Context, path string, _type string) (int32, error) {
	id_intf, id_resp, id_err := client.PathToSecretfolderIDApi.UtilityIdPathGet(auth, _type, path)

	if id_resp == nil || id_resp.StatusCode != 200 {
		err := GetFailedMsg(id_resp, id_err, "Get id "+_type)
		return 0, fmt.Errorf(err) 
	}
	json_id_resp := id_intf.(map[string]interface{})
	id := int32(json_id_resp["results"].(map[string]interface{})["id"].(float64))
	return id, nil
}

func FixCipherLen(cipher string, length int) string {
	padding := "="
	len_required := 32

	if length == len_required {
		return cipher
	} else if length > len_required {
		return cipher[0:32]
	} else {
		diff := len_required - length
		for i := 0; i < diff; i++ {
			cipher += padding
		}
		return cipher
	}
}

func NewFpamApiClient() (*fpam_go.APIClient, context.Context) {
	cfg := fpam_go.NewConfiguration()
	cfg.BasePath = viper.Get("address").(string) + "/api/v2"
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: viper.Get("skip-ssl").(bool)},
	}
	cfg.HTTPClient = &http.Client{Transport: tr}
	client := fpam_go.NewAPIClient(cfg)
	token := viper.Get("access-token").(string)
	cipher := os.Getenv("FPAM_AES")
	cipher_len := len(cipher)
	if cipher_len > 0 {
		cipher := FixCipherLen(cipher, cipher_len)
		token = Decrypt(token, cipher)
	}
	auth := context.WithValue(context.Background(), fpam_go.ContextAPIKey, fpam_go.APIKey{
		Key:    token,
		Prefix: "Bearer",
	})

	return client, auth
}

func Encrypt(plain string, secret string) string {
	aes, err := aes.NewCipher([]byte(secret))
	if err != nil {
		panic(err)
	}

	gcm, err := cipher.NewGCM(aes)
	if err != nil {
		panic(err)
	}

	nonce := make([]byte, gcm.NonceSize())
	_, err = rand.Read(nonce)
	if err != nil {
		panic(err)
	}

	cipher := gcm.Seal(nonce, nonce, []byte(plain), nil)
	dst := make([]byte, hex.EncodedLen(len(cipher)))
	hex.Encode(dst, cipher)
	return string(dst)
}

func Decrypt(encrypted string, secret string) string {
	aes, err := aes.NewCipher([]byte(secret))
	if err != nil {
		return encrypted
	}

	gcm, err := cipher.NewGCM(aes)
	if err != nil {
		return encrypted
	}
	dst := make([]byte, hex.DecodedLen(len(encrypted)))
	n, err := hex.Decode(dst, []byte(encrypted))
	if err != nil {
		return encrypted
	}
	dst = dst[:n]
	nonceSize := gcm.NonceSize()
	nonce, cipher := dst[:nonceSize], dst[nonceSize:]

	plain, err := gcm.Open(nil, []byte(nonce), []byte(cipher), nil)
	if err != nil {
		return encrypted
	}

	return string(plain)
}
