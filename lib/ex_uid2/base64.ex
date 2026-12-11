defmodule ExUid2.Base64 do
  @moduledoc """
  The base64 decoder of the tokens, which `ExUid2.Encryption` calls through the
  `:base64_decoder` module of the `:ex_uid2` config, at compile time:

      config :ex_uid2, base64_decoder: MyApp.Base64

  A decoder accepts both alphabets, standard and URL-safe, with or without the
  padding, and returns the decoded binary, or an error tuple. This module,
  the default, decodes with `:base64`.
  """

  @type error :: {:error, atom()} | {:error, atom(), String.t()}

  @callback decode(binary()) :: binary() | error()

  @behaviour __MODULE__

  @impl true
  @spec decode(binary()) :: binary() | error()
  def decode(bin) do
    bin
    |> String.replace("-", "+")
    |> String.replace("_", "/")
    |> :base64.decode(%{padding: false})
  rescue
    _ -> {:error, :invalid_base64}
  end
end
