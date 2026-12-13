defmodule ExUid2.Base64 do
  @moduledoc """
  The base64 decoder of the tokens and encoder of their ids, which ex_uid2
  calls through the `:base64_decoder` and `:base64_encoder` modules of the
  `:ex_uid2` config, at compile time:

      config :ex_uid2, base64_decoder: MyApp.Base64, base64_encoder: MyApp.Base64

  A decoder accepts both alphabets, standard and URL-safe, with or without the
  padding, and returns the decoded binary, or an error tuple. An encoder
  encodes in the standard alphabet, with the padding. This module, the
  default, uses `:base64`.
  """

  @type error :: {:error, atom()} | {:error, atom(), String.t()}

  @callback decode(binary()) :: binary() | error()
  @callback encode(binary()) :: binary()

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

  @impl true
  @spec encode(binary()) :: binary()
  def encode(bin), do: :base64.encode(bin)
end
