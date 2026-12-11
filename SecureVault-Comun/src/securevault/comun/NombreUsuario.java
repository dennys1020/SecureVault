package securevault.comun;

import java.util.regex.Pattern;

public final class NombreUsuario {

    private static final Pattern FORMATO_USUARIO = Pattern.compile("^[a-z][a-z0-9_]{3,29}$");
    private static final String USUARIO_INVALIDO = "Nombre de usuario inválido";

    private final String valor;

    public NombreUsuario(String valor) {
        if (valor == null || !FORMATO_USUARIO.matcher(valor).matches()) {
            throw new ValidacionExcepcion(USUARIO_INVALIDO);
        }
        this.valor = valor;
    }

    public String getValor() {
        return valor;
    }

    @Override
    public boolean equals(Object otro) {
        return otro instanceof NombreUsuario && valor.equals(((NombreUsuario) otro).valor);
    }

    @Override
    public int hashCode() {
        return valor.hashCode();
    }

    @Override
    public String toString() {
        return valor;
    }
}
