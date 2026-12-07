package securevault.core.dominio;

import securevault.comun.ExcepcionValidacion;

import java.util.regex.Pattern;

/** Primitiva de dominio: nombre de usuario en minúsculas, 4 a 30 caracteres. */
public final class NombreUsuario {

    private static final Pattern FORMATO = Pattern.compile("^[a-z][a-z0-9_]{3,29}$");

    private final String valor;

    public NombreUsuario(String valor) {
        if (valor == null || !FORMATO.matcher(valor).matches()) {
            throw new ExcepcionValidacion("Nombre de usuario inválido");
        }
        this.valor = valor;
    }

    public String valor() {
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
