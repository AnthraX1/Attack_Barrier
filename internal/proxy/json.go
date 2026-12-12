/*
Copyright (c) 2018-2023 Kuba Gretzky. All rights reserved.

This source file is derived from evilginx2 (https://github.com/kgretzky/evilginx2)
core/http_proxy.go (SetJSONVariable). Originally a modified version of bettercap
(https://github.com/bettercap/bettercap). Credits go to Simone Margaritelli
(@evilsocket) for providing awesome piece of code!

Attack Barrier keeps JSON body mutation only. Credential capture is not included.
*/

package proxy

import "encoding/json"

// SetJSONVariable sets the value of the specified key in the JSON body.
func SetJSONVariable(body []byte, key string, value interface{}) ([]byte, error) {
	var data map[string]interface{}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, err
	}
	data[key] = value
	newBody, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	return newBody, nil
}
