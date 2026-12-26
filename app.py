
import os
from dotenv import load_dotenv

load_dotenv(override=True)

from functools import wraps
from flask import Flask, jsonify, request, render_template
import yfinance as yf

from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from flask_mail import Mail, Message

from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    jwt_required,
    get_jwt_identity,
    get_jwt
)

from werkzeug.security import generate_password_hash

import hashlib
import math
import secrets

from models import (
    db_session,
    Usuario,
    Empresa,
    Usuario_empresa,
    Investimento_acao,
    Investimento,
    Renda_fixa,
    Cotacao,
    Indicador_financeiro,
    Historico_investimento,
    Historico_carteira,
    Simulacao,
    Item_simulacao,
    Categoria_financeira,
    Movimentacao_financeira,
    Orcamento,
    Aporte_meta,
    Meta_financeira,
    Planejamento_financeiro,
    Comentario,
    Curtida,
    Postagem,
    Sala_chat,
    Mensagem,
    Participante_sala,
    Participante_conversa,
    Conversa_privada,
    Solicitacao_conversa,
    Bloqueio_usuario,
    Denuncia,
    Notificacao,
    inicializar_banco
)



app = Flask(__name__)

with app.app_context():
    print("\nROTAS REGISTRADAS:")
    for regra in app.url_map.iter_rules():
        if "recuperar-senha" in regra.rule:
            print(regra.rule, regra.methods)

app.config['SECRET_KEY'] = os.getenv('SECRET_KEY')
app.config['JWT_SECRET_KEY'] = os.getenv('JWT_SECRET_KEY')
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(minutes=30)

app.config['JWT_TOKEN_LOCATION'] = ['headers']
app.config['JWT_HEADER_NAME'] = 'Authorization'
app.config['JWT_HEADER_TYPE'] = 'Bearer'

app.config['MAIL_SERVER'] = 'smtp-relay.brevo.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USE_SSL'] = False

app.config['MAIL_USERNAME'] = os.getenv('MAIL_USERNAME')
app.config['MAIL_PASSWORD'] = os.getenv('MAIL_PASSWORD')
app.config['MAIL_DEFAULT_SENDER'] = os.getenv('MAIL_DEFAULT_SENDER')

if not app.config['SECRET_KEY'] or not app.config['JWT_SECRET_KEY']:
    raise RuntimeError("SECRET_KEY e JWT_SECRET_KEY devem estar configuradas")

mail = Mail(app)
jwt = JWTManager(app)

DESVIAR_PROXY = {"http": None, "https": None}

API_URL = os.getenv(
    'API_URL',
    'http://127.0.0.1:5000'
).rstrip('/')

print("API_URL CONFIGURADA:", API_URL)


def enviar_email_verificacao(usuario):
    # Gera um token seguro e aleatório
    token = secrets.token_urlsafe(32)

    # Salva somente o hash do token
    usuario.email_token_hash = hashlib.sha256(
        token.encode('utf-8')
    ).hexdigest()

    # Define validade de 30 minutos
    usuario.email_token_expira_em = (
        datetime.now(timezone.utc) + timedelta(minutes=30)
    )

    # Verifica a URL configurada
    app.logger.info("API_URL NO ENVIO: %s", API_URL)

    # Monta o link de confirmação
    link = f"{API_URL}/verificar-email?token={token}"

    # Registra somente o domínio, sem expor o token
    app.logger.info(
        "DOMÍNIO DO LINK: %s",
        link.split("?")[0]
    )

    # Monta o email
    mensagem = Message(
        subject="Confirme seu e-mail - Precision Invest",
        recipients=[usuario.email]
    )

    mensagem.body = f"""
Olá, {usuario.nome}!

Seu cadastro no Invest foi iniciado.

Para confirmar seu endereço de e-mail, acesse o link abaixo:

{link}

Este link é válido por 30 minutos.

Se você não realizou esse cadastro, ignore esta mensagem.

Precision Invest
"""

    # Envia o email
    mail.send(mensagem)

    app.logger.info("EMAIL DE VERIFICAÇÃO ENVIADO COM SUCESSO")

def enviar_email_recuperacao_senha(usuario):
    # Gera token seguro
    token = secrets.token_urlsafe(32)

    # Salva somente o hash
    usuario.senha_token_hash = hashlib.sha256(
        token.encode('utf-8')
    ).hexdigest()

    # Define validade de 30 minutos
    usuario.senha_token_expira_em = (
        datetime.now(timezone.utc) + timedelta(minutes=30)
    )

    # Monta o link
    link = f"{API_URL}/recuperar-senha?token={token}"

    # Monta o email
    mensagem = Message(
        subject="Recuperação de senha - Invest",
        recipients=[usuario.email]
    )

    mensagem.body = f"""
Olá, {usuario.nome}!

Recebemos uma solicitação para recuperar sua senha no Invest.

Para cadastrar uma nova senha, acesse:

{link}

Este link é válido por 30 minutos e só pode ser utilizado uma vez.

Se você não solicitou esta recuperação, ignore este e-mail.

Invest
"""

    mail.send(mensagem)

def enviar_email_alteracao_senha(usuario):
    token = secrets.token_urlsafe(32)

    usuario.senha_token_hash = hashlib.sha256(
        token.encode('utf-8')
    ).hexdigest()

    usuario.senha_token_expira_em = datetime.now(timezone.utc) + timedelta(minutes=30)

    link = f"{API_URL}/confirmar-alteracao-senha?token={token}"

    mensagem = Message(
        subject="Confirmação de alteração de senha - Precision Invest",
        recipients=[usuario.email]
    )

    mensagem.body = f"""Olá, {usuario.nome}!

Recebemos uma solicitação para alterar a senha da sua conta Precision Invest.

Para confirmar a alteração, acesse o link abaixo:

{link}

Este link é válido por 30 minutos e só pode ser utilizado uma vez.

Se você não solicitou essa alteração, ignore este e-mail.
Sua senha atual continuará funcionando.

Precision Invest
"""

    mail.send(mensagem)


@app.teardown_appcontext
def shutdown_session(exception=None):
    db_session.remove()


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        current_user = get_jwt_identity()
        print(f"current_user:{current_user}")

        try:
            # CORRIGIDO: Alterado 'Funcionario.id' para 'Funcionario.id_usuario'
            sql = select(Usuario).where(Usuario.id_usuario == current_user)
            usuario_existente = db_session.execute(sql).scalar()
            print(f'Usuario existente: {usuario_existente}')

            # CORRIGIDO: Alterado 'usuario_existente.papel' para 'usuario_existente.perfil'
            if usuario_existente and usuario_existente.perfil == "admin":
                return fn(*args, **kwargs)

            dado = {
                "msg": "Acesso negado: Requer privilégio de administrador"
            }
            return jsonify(dado), 403
        except Exception as e:
            print("Erro admin_required:", e)
            dado = {
                "msg": "Erro ao verificar privilégio"
            }
            return jsonify(dado), 500  # Alterado para 500 (Erro interno do servidor)

    return wrapper

@app.route('/', methods=['GET'])
def principal():
    print(f"def_identificacaoxx {str(datetime.now())}")
    dados = {
        "msg": "COD: 3jUU",
        "atualizado_em": str(datetime.now())
    }
    return jsonify(dados), 200

@app.route('/login', methods=['POST'])
def login():
    try:
        dados_entrada = request.get_json(silent=True)

        if not dados_entrada:
            return jsonify({"msg": "JSON inválido"}), 400

        email = dados_entrada.get("email")
        senha = dados_entrada.get("senha")

        if not email or not senha:
            return jsonify({
                "msg": "Email e senha são obrigatórios"
            }), 400

        email = email.strip().lower()

        sql = select(Usuario).where(
            Usuario.email == email
        )

        usuario_existente = db_session.execute(
            sql
        ).scalar_one_or_none()

        if not usuario_existente:
            return jsonify({
                "msg": "Credenciais inválidas"
            }), 401

        if not usuario_existente.check_password_hash(senha):
            return jsonify({
                "msg": "Credenciais inválidas"
            }), 401

        if not usuario_existente.email_verificado:
            return jsonify({
                "msg": "Confirme seu e-mail antes de acessar sua conta"
            }), 403

        acess_token = create_access_token(
            identity=str(usuario_existente.id_usuario)
        )

        return jsonify({
            "access_token": acess_token,
            "token_type": "Bearer"
        }), 200

    except Exception:
        app.logger.exception("Erro interno durante o login")

        return jsonify({
            "msg": "Erro interno ao realizar login"
        }), 500

    finally:
        db_session.remove()
@app.route('/verificar-email', methods=['GET'])
def pagina_verificar_email():
    token = request.args.get('token', '').strip()

    app.logger.info(
        "VERIFICACAO: token recebido? %s",
        bool(token)
    )

    if not token:
        return "Link de confirmação inválido.", 400

    return render_template(
        'confirmar_email.html',
        token=token
    )

@app.route('/esqueci-senha', methods=['POST'])
def esqueci_senha():
    try:
        dados = request.get_json(silent=True)

        if not isinstance(dados, dict):
            return jsonify({"msg": "Dados inválidos."}), 400

        email = str(dados.get('email') or '').strip().lower()

        if not email or len(email) > 100:
            return jsonify({"msg": "Informe um e-mail válido."}), 400

        usuario = db_session.execute(
            select(Usuario).where(
                Usuario.email == email
            )
        ).scalar_one_or_none()

        # Não revela se o e-mail está cadastrado
        if usuario and usuario.email_verificado:
            enviar_email_recuperacao_senha(usuario)
            db_session.commit()

        return jsonify({
            "msg": "Se o e-mail estiver cadastrado e verificado, você receberá as instruções de recuperação."
        }), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao solicitar recuperação de senha")

        return jsonify({
            "msg": "Não foi possível processar a solicitação."
        }), 500

    finally:
        db_session.remove()

@app.route('/recuperar-senha', methods=['GET'])
def pagina_recuperar_senha():
    token = request.args.get('token', '').strip()

    if not token:
        return "Link de recuperação inválido.", 400

    return render_template(
        'recuperar_senha.html',
        token=token
    )


@app.route('/recuperar-senha', methods=['PUT'])
def confirmar_recuperacao_senha():
    try:
        dados = request.get_json(silent=True)

        if not isinstance(dados, dict):
            return jsonify({"msg": "Dados inválidos."}), 400

        token = str(dados.get('token') or '').strip()
        senha = dados.get('senha')
        confirmar_senha = dados.get('confirmar_senha')

        if not token:
            return jsonify({"msg": "Token não informado."}), 400

        if not isinstance(senha, str) or len(senha) < 8:
            return jsonify({
                "msg": "A senha deve ter pelo menos 8 caracteres."
            }), 400

        if len(senha) > 128:
            return jsonify({
                "msg": "A senha ultrapassa o tamanho permitido."
            }), 400

        if senha != confirmar_senha:
            return jsonify({
                "msg": "As senhas não coincidem."
            }), 400

        # Localiza o usuário pelo hash do token
        token_hash = hashlib.sha256(
            token.encode('utf-8')
        ).hexdigest()

        usuario = db_session.execute(
            select(Usuario).where(
                Usuario.senha_token_hash == token_hash
            )
        ).scalar_one_or_none()

        if not usuario:
            return jsonify({
                "msg": "Link inválido ou já utilizado."
            }), 400

        # Verifica a validade do token
        expiracao = usuario.senha_token_expira_em

        if not expiracao:
            return jsonify({
                "msg": "Link expirado. Solicite uma nova recuperação."
            }), 400

        if expiracao.tzinfo is None:
            expiracao = expiracao.replace(tzinfo=timezone.utc)

        if expiracao < datetime.now(timezone.utc):
            return jsonify({
                "msg": "Link expirado. Solicite uma nova recuperação."
            }), 400

        # Atualiza a senha
        usuario.set_senha_hash(senha)

        # Invalida o token
        usuario.senha_pendente_hash = None
        usuario.senha_token_hash = None
        usuario.senha_token_expira_em = None

        db_session.commit()

        return jsonify({
            "msg": "Senha recuperada com sucesso!"
        }), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao recuperar senha")

        return jsonify({
            "msg": "Erro interno ao recuperar senha."
        }), 500

    finally:
        db_session.remove()


@app.route('/confirmar-email', methods=['POST'])
def verificar_email():
    try:
        dados = request.get_json(silent=True)

        if not dados:
            return jsonify({"msg": "Dados inválidos"}), 400

        token = dados.get('token', '').strip()

        if not token:
            return jsonify({
                "msg": "Token de verificação não informado"
            }), 400

        # GERAR HASH DO TOKEN
        token_hash = hashlib.sha256(
            token.encode('utf-8')
        ).hexdigest()

        # BUSCAR USUARIO
        consulta = select(Usuario).where(
            Usuario.email_token_hash == token_hash
        )

        usuario = db_session.execute(
            consulta
        ).scalar_one_or_none()

        if not usuario:
            return jsonify({
                "msg": "Link inválido ou já utilizado"
            }), 400

        # VERIFICAR EXPIRACAO DO TOKEN
        if not usuario.email_token_expira_em:
            return jsonify({
                "msg": "Link expirado. Solicite um novo e-mail."
            }), 400

        data_expiracao = usuario.email_token_expira_em

        # AJUSTAR FUSO HORARIO
        if data_expiracao.tzinfo is None:
            data_expiracao = data_expiracao.replace(
                tzinfo=timezone.utc
            )

        agora = datetime.now(timezone.utc)

        if data_expiracao < agora:
            return jsonify({
                "msg": "Link expirado. Solicite um novo e-mail."
            }), 400

        # ATIVAR USUARIO
        usuario.email_verificado = True
        usuario.status = 'ATIVO'

        usuario.email_token_hash = None
        usuario.email_token_expira_em = None

        db_session.commit()

        return jsonify({
            "msg": "E-mail confirmado com sucesso! Sua conta está ativa."
        }), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao verificar e-mail")

        return jsonify({
            "msg": "Erro interno ao verificar e-mail"
        }), 500

    finally:
        db_session.remove()



@app.route('/confirmar-alteracao-senha', methods=['GET'])
def pagina_confirmar_alteracao_senha():
    token = request.args.get('token', '').strip()

    if not token:
        return "Link de confirmação inválido.", 400

    return render_template(
        'confirmar_alteracao_senha.html',
        token=token
    )


@app.route('/confirmar-alteracao-senha', methods=['POST'])
def confirmar_alteracao_senha():
    try:
        dados = request.get_json(silent=True)

        if not dados:
            return jsonify({"msg": "Dados inválidos"}), 400

        token = dados.get('token', '').strip()

        if not token:
            return jsonify({"msg": "Token não informado"}), 400

        token_hash = hashlib.sha256(
            token.encode('utf-8')
        ).hexdigest()

        usuario = db_session.execute(
            select(Usuario).where(
                Usuario.senha_token_hash == token_hash
            )
        ).scalar_one_or_none()

        if not usuario:
            return jsonify({
                "msg": "Link inválido ou já utilizado."
            }), 400

        if (
            not usuario.senha_token_expira_em
            or usuario.senha_token_expira_em < datetime.now(timezone.utc)
        ):
            return jsonify({
                "msg": "Link expirado. Solicite uma nova alteração."
            }), 400

        if not usuario.senha_pendente_hash:
            return jsonify({
                "msg": "Não existe uma alteração de senha pendente."
            }), 400

        usuario.senha_hash = usuario.senha_pendente_hash

        usuario.senha_pendente_hash = None
        usuario.senha_token_hash = None
        usuario.senha_token_expira_em = None

        db_session.commit()

        return jsonify({
            "msg": "Senha alterada com sucesso!"
        }), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao confirmar alteração de senha")

        return jsonify({
            "msg": "Erro interno ao alterar senha."
        }), 500

    finally:
        db_session.remove()



@app.route('/reenviar-verificacao', methods=['POST'])
def reenviar_verificacao():
    try:
        dados = request.get_json(silent=True)

        if not dados:
            return jsonify({"msg": "Dados inválidos"}), 400

        email = str(dados.get('email') or '').strip().lower()

        if not email:
            return jsonify({"msg": "Informe o e-mail"}), 400

        consulta = select(Usuario).where(Usuario.email == email)
        usuario = db_session.execute(consulta).scalar_one_or_none()

        mensagem = {
            "msg": "Se existir uma conta pendente para este e-mail, "
                   "um novo link de confirmação será enviado."
        }

        if usuario and not usuario.email_verificado:
            enviar_email_verificacao(usuario)
            db_session.commit()

        return jsonify(mensagem), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao reenviar verificação")

        return jsonify({
            "msg": "Erro interno ao reenviar e-mail"
        }), 500

    finally:
        db_session.remove()






@app.route('/usuarios', methods=['POST'])
def cadastro():
    try:
        dados = request.get_json(silent=True)

        if not dados:
            return jsonify({"msg": "JSON inválido"}), 400

        nome = dados.get('nome')
        email = dados.get('email')
        cpf = dados.get('cpf')
        senha = dados.get('senha')
        telefone = dados.get('telefone')

        if not nome or not email or not senha or not cpf or not telefone:
            return jsonify({
                "msg": "Email, nome, senha, CPF e telefone são obrigatórios"
            }), 400

        nome = str(nome).strip()
        email = str(email).strip().lower()
        cpf = str(cpf).strip()
        telefone = str(telefone).strip()

        if len(senha) < 8:
            return jsonify({
                "msg": "A senha deve ter pelo menos 8 caracteres"
            }), 400

        if len(nome) > 100 or len(email) > 100:
            return jsonify({
                "msg": "Nome ou email excede o limite permitido"
            }), 400

        # VERIFICAR EMAIL EXISTENTE
        user_check = select(Usuario).where(Usuario.email == email)
        usuario_existente = db_session.execute(
            user_check
        ).scalar_one_or_none()

        if usuario_existente:
            if not usuario_existente.email_verificado:
                enviar_email_verificacao(usuario_existente)
                db_session.commit()

                return jsonify({
                    "msg": "Conta pendente encontrada. Um novo link de confirmação foi enviado.",
                    "user_id": usuario_existente.id_usuario,
                    "email_verificado": False
                }), 200

            return jsonify({
                "msg": "Este e-mail já possui uma conta cadastrada."
            }), 409

        # VERIFICAR CPF EXISTENTE
        cpf_check = select(Usuario).where(Usuario.cpf == cpf)
        cpf_existente = db_session.execute(
            cpf_check
        ).scalar_one_or_none()

        if cpf_existente:
            return jsonify({
                "msg": "Este CPF já está cadastrado."
            }), 409

        # CRIAR USUARIO
        novo_usuario = Usuario(
            nome=nome,
            email=email,
            cpf=cpf,
            telefone=telefone,
            email_verificado=False,
            perfil='usuario',
            status='PENDENTE'
        )

        novo_usuario.set_senha_hash(senha)

        db_session.add(novo_usuario)

        enviar_email_verificacao(novo_usuario)
        db_session.commit()

        return jsonify({
            "msg": "Cadastro iniciado. Confirme seu email para ativar a conta.",
            "user_id": novo_usuario.id_usuario,
            "email_verificado": False
        }), 201

    except IntegrityError:
        db_session.rollback()

        return jsonify({
            "msg": "Este e-mail ou CPF já está cadastrado. Verifique seus dados."
        }), 409

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao registrar usuário")

        return jsonify({
            "msg": "Erro interno ao registrar usuário"
        }), 500

    finally:
        db_session.remove()




@app.route('/usuarios', methods=['GET'])
@jwt_required()
@admin_required
def listar_usuarios():
    try:
        stmt = select(Usuario)
        users_result = db_session.execute(stmt).scalars().all()

        users_result = [user.serialize() for user in users_result]

        return jsonify(users_result), 200

    except Exception as e:
        db_session.rollback()
        print("Erro ao listar usuários:", e)

        dados = {
            "msg": "Erro ao listar usuários"
        }

        return jsonify(dados), 500



@app.route('/usuarios/<int:id>', methods=['PUT'])
@jwt_required()
def atualizar_usuario(id):

    usuario_logado = get_jwt_identity()

    if str(usuario_logado) != str(id):
        return jsonify({
            "msg": "Acesso negado. Você só pode atualizar seu próprio perfil."
        }), 403

    data = request.get_json(silent=True)

    if not isinstance(data, dict) or not data:
        return jsonify({"msg": "JSON inválido"}), 400

    try:
        usuario = db_session.get(Usuario, id)

        if usuario is None:
            return jsonify({"msg": "Usuário não encontrado."}), 404

        nome_novo = None
        senha_nova = None

        if 'nome' in data:
            nome_novo = str(data.get('nome') or '').strip()

            if not nome_novo or len(nome_novo) > 100:
                return jsonify({
                    "msg": "O nome deve ter entre 1 e 100 caracteres."
                }), 400

        if 'email' in data:
            return jsonify({
                "msg": "A alteração de e-mail precisa de um processo próprio de confirmação."
            }), 400

        if 'senha' in data:
            senha_nova = data.get('senha')

            if not isinstance(senha_nova, str) or len(senha_nova) < 8:
                return jsonify({
                    "msg": "A senha deve ter pelo menos 8 caracteres."
                }), 400

            if len(senha_nova) > 128:
                return jsonify({
                    "msg": "A senha ultrapassa o tamanho permitido."
                }), 400

        if nome_novo is not None:
            usuario.nome = nome_novo

        if senha_nova is not None:
            usuario.senha_pendente_hash = generate_password_hash(senha_nova)

            enviar_email_alteracao_senha(usuario)

        db_session.commit()

        if senha_nova is not None:
            return jsonify({
                "msg": "Solicitação recebida! Enviamos um e-mail para confirmar a alteração da senha.",
                "senha_alteracao_pendente": True
            }), 200

        return jsonify({
            "msg": "Usuário atualizado com sucesso."
        }), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao atualizar usuário")

        return jsonify({
            "msg": "Erro interno ao atualizar usuário."
        }), 500

    finally:
        db_session.remove()




@app.route('/usuarios/<int:id>', methods=['GET'])
@jwt_required()
def obter_detalhes_usuario(id):
    # --- 1. IDENTIFICAÇÃO NATIVA (Usa a claim 'sub' gerada no login) ---
    usuario_logado_id = get_jwt_identity()

    # Validação segura convertendo ambos os lados para string limpa
    if str(usuario_logado_id).strip() != str(id).strip():
        dados = {
            "msg": "Acesso negado. Você só pode visualizar o seu próprio perfil.",
            "seu_id_no_token": usuario_logado_id,
            "id_que_voce_tentou_ver": id
        }
        return jsonify(dados), 403

    try:
        # --- 2. BUSCA NO BANCO DE DADOS ---
        usuario = db_session.get(Usuario, id)

        # --- 3. VALIDAÇÃO DE EXISTÊNCIA (404) ---
        if usuario is None:
            return jsonify({"msg": "Usuário não encontrado."}), 404

        # --- 4. MONTAGEM DA RESPOSTA SEGURA ---
        detalhes_usuario = {
            "id_usuario": usuario.id_usuario,
            "nome": usuario.nome,
            "email": usuario.email,

            "data_cadastro": usuario.data_cadastro if hasattr(usuario, 'data_cadastro') else None
        }
        return jsonify(detalhes_usuario), 200

    except Exception as e:
        print("Erro ao obter detalhes do usuário:", str(e))
        dados = {"msg": "Erro interno ao buscar detalhes do usuário."}
        return jsonify(dados), 500



def api_obter_usuario_por_cpf(cpf):
    try:
        if not isinstance(cpf, str):
            return jsonify({"erro": "CPF inválido"}), 400

        cpf = ''.join(filter(str.isdigit, cpf))

        if len(cpf) != 11:
            return jsonify({"erro": "CPF inválido"}), 400

        usuario = db_session.execute(
            select(Usuario).where(Usuario.cpf == cpf)
        ).scalar_one_or_none()

        if not usuario:
            return jsonify({"erro": "Usuário não localizado"}), 404

        return jsonify({
            "nome": usuario.nome,
            "cpf": usuario.cpf,
            "email": usuario.email
        }), 200

    except Exception:
        app.logger.exception("Erro ao consultar usuário por CPF")

        return jsonify({
            "erro": "Erro interno ao consultar usuário."
        }), 500




def obter_historico(ticker):
    try:
        if not isinstance(ticker, str):
            return {"labels": [], "valores": []}

        t = ticker.strip().upper()

        if not t or len(t) > 15:
            return {"labels": [], "valores": []}

        if not t.endswith('.SA'):
            t += '.SA'

        acao = yf.Ticker(t)
        hist = acao.history(period="1d", interval="5m")

        if hist.empty or "Close" not in hist.columns:
            return {"labels": [], "valores": []}

        hist = hist.dropna(subset=["Close"])

        return {
            "labels": hist.index.strftime("%H:%M").tolist(),
            "valores": [
                round(float(valor), 2)
                for valor in hist["Close"].tolist()
            ]
        }

    except Exception:
        app.logger.exception(
            "Erro ao buscar histórico do ticker %s",
            ticker
        )

        return {"labels": [], "valores": []}




def obter_preco_atual(ticker):
    try:
        if not isinstance(ticker, str):
            return None

        t = ticker.strip().upper()

        if not t or len(t) > 15:
            return None

        if not t.endswith('.SA'):
            t += '.SA'

        acao = yf.Ticker(t)
        dados = acao.history(period="1d")

        if dados.empty or "Close" not in dados.columns:
            return None

        precos = dados["Close"].dropna()

        if precos.empty:
            return None

        preco = float(precos.iloc[-1])

        return round(preco, 2)

    except Exception:
        app.logger.exception(
            "Erro ao buscar preço do ticker %s",
            ticker
        )
        return None



import math


def buscar_dados_empresa_yf(ticker):
    try:
        if not isinstance(ticker, str):
            return None

        t = ticker.strip().upper()

        if not t or len(t) > 15:
            return None

        if not t.endswith('.SA'):
            t += '.SA'

        acao = yf.Ticker(t)
        info = acao.info

        if not isinstance(info, dict) or not info:
            return None

        def numero_valido(valor):
            try:
                numero = float(valor)

                if not math.isfinite(numero):
                    return None

                return numero
            except (TypeError, ValueError):
                return None

        def converter_porcentagem(valor):
            numero = numero_valido(valor)

            if numero is None:
                return None

            return round(numero * 100, 2)

        preco = numero_valido(
            info.get('currentPrice')
        )

        if preco is None:
            preco = numero_valido(
                info.get('regularMarketPrice')
            )

        nome = info.get('longName') or info.get('shortName')

        if preco is None or preco <= 0 or not nome:
            return None

        dy_raw = info.get('dividendYield')
        payout_raw = info.get('payoutRatio')
        roe_raw = info.get('returnOnEquity')
        roa_raw = info.get('returnOnAssets')

        return {
            "preco_atual": round(preco, 2),
            "nome_empresa": nome,
            "setor": info.get('sector'),
            "tipo_acao": info.get('quoteType'),
            "valor_mercado": numero_valido(info.get('marketCap')),
            "patrimonio": numero_valido(info.get('totalStockholderEquity')),
            "ativos": numero_valido(info.get('totalAssets')),
            "lucro_liquido": numero_valido(info.get('netIncomeToCommon')),
            "dividendos_12m": numero_valido(info.get('dividendRate')),
            "payout": converter_porcentagem(payout_raw),
            "dy": converter_porcentagem(dy_raw),
            "roe": converter_porcentagem(roe_raw),
            "roa": converter_porcentagem(roa_raw),
            "roic": None,
            "divida": numero_valido(info.get('totalDebt')),
            "relatorio": info.get('longBusinessSummary')
        }

    except Exception:
        app.logger.exception(
            "Erro ao buscar dados completos do ticker %s",
            ticker
        )
        return None




import math


def gerar_relatorio_automatico(dados):
    try:
        if not isinstance(dados, dict):
            return "Não foi possível gerar o relatório: dados inválidos."

        def numero_valido(valor):
            try:
                numero = float(valor)

                if not math.isfinite(numero):
                    return None

                return numero
            except (TypeError, ValueError):
                return None

        def formatar_moeda(valor):
            numero = numero_valido(valor)

            if numero is None:
                return "não divulgado"

            return f"R$ {numero:,.2f}"

        def formatar_porcentagem(valor):
            numero = numero_valido(valor)

            if numero is None:
                return "não informado"

            return f"{numero:.2f}%"

        nome = dados.get('nome_empresa') or 'Empresa não identificada'
        setor = dados.get('setor') or 'não informado'

        valor_mercado = formatar_moeda(
            dados.get('valor_mercado')
        )

        dy = formatar_porcentagem(
            dados.get('dy')
        )

        roe = formatar_porcentagem(
            dados.get('roe')
        )

        divida = formatar_moeda(
            dados.get('divida')
        )

        descricao = dados.get('relatorio') or 'Sem descrição adicional.'

        return (
            f"Relatório Fundamentalista - {nome}\n"
            f"• Setor de atuação: {setor}\n"
            f"• Valor de Mercado: {valor_mercado}\n"
            f"• Dividend Yield (12m): {dy}\n"
            f"• Retorno sobre Patrimônio (ROE): {roe}\n"
            f"• Dívida Total: {divida}\n\n"
            f"Perfil Corporativo:\n{descricao}"
        )

    except Exception:
        app.logger.exception("Erro ao gerar relatório automático")
        return "Não foi possível gerar o relatório."



@app.route('/cadastrar_empresa', methods=['GET', 'POST'])
@jwt_required()
@admin_required
def api_empresa():

    # MÉTODO POST: CADASTRAR EMPRESA
    if request.method == 'POST':
        try:
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict):
                return jsonify({
                    "erro": "JSON inválido ou malformado."
                }), 400

            # O usuário envia apenas o ticker
            ticker = dados.get('ticker')

            if not isinstance(ticker, str):
                return jsonify({
                    "erro": "Ticker inválido."
                }), 400

            ticker = ticker.strip().upper()

            if ticker.endswith('.SA'):
                ticker = ticker[:-3]

            if not ticker:
                return jsonify({
                    "erro": "O campo 'ticker' é obrigatório."
                }), 400

            if not ticker.isalnum() or not 4 <= len(ticker) <= 6:
                return jsonify({
                    "erro": "Formato de ticker inválido."
                }), 400

            # 1. Verifica se já está cadastrado
            empresa_existente = db_session.query(Empresa).filter(
                Empresa.ticker == ticker
            ).first()

            if empresa_existente:
                return jsonify({
                    "erro": f"A empresa '{ticker}' já está cadastrada."
                }), 409

            # 2. Busca os dados no Yahoo Finance
            dados_yf = buscar_dados_empresa_yf(ticker)

            if not dados_yf:
                return jsonify({
                    "erro": f"Não foi possível encontrar dados para o ticker '{ticker}' na B3."
                }), 404

            # 3. Gera o relatório
            relatorio_texto = gerar_relatorio_automatico(dados_yf)

            # 4. Cria a empresa
            nova_empresa = Empresa(
                nome_empresa=dados_yf['nome_empresa'],
                ticker=ticker,
                setor=dados_yf['setor'],
                tipo_acao=dados_yf['tipo_acao'],
                valor_mercado=dados_yf['valor_mercado'],
                patrimonio=dados_yf['patrimonio'],
                ativos=dados_yf['ativos'],
                lucro_liquido=dados_yf['lucro_liquido'],
                dividendos_12m=dados_yf['dividendos_12m'],
                payout=dados_yf['payout'],
                dy=dados_yf['dy'],
                roe=dados_yf['roe'],
                roa=dados_yf['roa'],
                roic=dados_yf['roic'],
                divida=dados_yf['divida'],
                relatorio=relatorio_texto
            )

            # 5. Salva no banco
            db_session.add(nova_empresa)
            db_session.commit()

            return jsonify({
                "mensagem": "Empresa cadastrada automaticamente com sucesso!",
                "id_empresa": nova_empresa.id_empresa,
                "ticker": nova_empresa.ticker,
                "nome_empresa": nova_empresa.nome_empresa,
                "setor": nova_empresa.setor,
                "preco_atual": dados_yf['preco_atual'],
                "dy": dados_yf['dy'],
                "roe": dados_yf['roe'],
                "relatorio": nova_empresa.relatorio
            }), 201

        except IntegrityError:
            db_session.rollback()

            return jsonify({
                "erro": "Não foi possível cadastrar: registro duplicado ou outra restrição de integridade."
            }), 409

        except Exception:
            db_session.rollback()
            app.logger.exception("Erro interno ao cadastrar empresa")

            return jsonify({
                "erro": "Erro interno ao cadastrar empresa."
            }), 500

    # MÉTODO GET: LISTAGEM PAGINADA
    page = request.args.get('page', 1, type=int)

    if page < 1:
        return jsonify({
            "erro": "A página deve ser maior que zero."
        }), 400

    per_page = 3
    offset = (page - 1) * per_page

    try:
        total_empresas = db_session.query(Empresa).count()

        total_pages = (total_empresas + per_page - 1) // per_page

        resultado = db_session.query(Empresa).order_by(
            Empresa.id_empresa.desc()
        ).offset(offset).limit(per_page).all()

        lista_empresas = [{
            "id_empresa": e.id_empresa,
            "nome_empresa": e.nome_empresa,
            "ticker": e.ticker,
            "setor": e.setor,
            "valor_mercado": float(e.valor_mercado) if e.valor_mercado is not None else None,
            "dy": float(e.dy) if e.dy is not None else None,
            "roe": float(e.roe) if e.roe is not None else None,
            "divida": float(e.divida) if e.divida is not None else None,
            "relatorio": e.relatorio
        } for e in resultado]

        return jsonify({
            "lista_empresas": lista_empresas,
            "current_page": page,
            "total_pages": total_pages,
            "total_empresas": total_empresas
        }), 200

    except Exception:
        app.logger.exception("Erro ao listar empresas")

        return jsonify({
            "erro": "Erro interno ao listar as empresas."
        }), 500




@app.route('/empresa/<string:ticker>', methods=['PUT', 'DELETE'])
@jwt_required()
@admin_required
def gerenciar_empresa(ticker):

    try:
        # 1. VALIDAÇÃO DO TICKER
        ticker_limpo = ticker.strip().upper()

        if ticker_limpo.endswith('.SA'):
            ticker_limpo = ticker_limpo[:-3]

        if not ticker_limpo or not ticker_limpo.isalnum() or not 4 <= len(ticker_limpo) <= 6:
            return jsonify({
                "erro": "Ticker inválido."
            }), 400

        # 2. BUSCA A EMPRESA NO BANCO
        empresa = db_session.query(Empresa).filter(
            Empresa.ticker == ticker_limpo
        ).first()

        if not empresa:
            return jsonify({
                "erro": f"Empresa com ticker '{ticker_limpo}' não encontrada."
            }), 404

        # 3. MÉTODO PUT: ATUALIZAR EMPRESA
        if request.method == 'PUT':

            dados_yf = buscar_dados_empresa_yf(ticker_limpo)

            if not dados_yf:
                return jsonify({
                    "erro": f"Não foi possível obter dados atualizados para '{ticker_limpo}' no Yahoo Finance."
                }), 502

            empresa.nome_empresa = dados_yf['nome_empresa']
            empresa.setor = dados_yf['setor']
            empresa.tipo_acao = dados_yf['tipo_acao']
            empresa.valor_mercado = dados_yf['valor_mercado']
            empresa.patrimonio = dados_yf['patrimonio']
            empresa.ativos = dados_yf['ativos']
            empresa.lucro_liquido = dados_yf['lucro_liquido']
            empresa.dividendos_12m = dados_yf['dividendos_12m']
            empresa.payout = dados_yf['payout']
            empresa.dy = dados_yf['dy']
            empresa.roe = dados_yf['roe']
            empresa.roa = dados_yf['roa']
            empresa.roic = dados_yf['roic']
            empresa.divida = dados_yf['divida']
            empresa.relatorio = gerar_relatorio_automatico(dados_yf)

            db_session.commit()

            return jsonify({
                "mensagem": f"Dados da empresa '{ticker_limpo}' atualizados com sucesso!",
                "id_empresa": empresa.id_empresa,
                "ticker": empresa.ticker,
                "nome_empresa": empresa.nome_empresa,
                "preco_atual": dados_yf['preco_atual'],
                "dy": dados_yf['dy'],
                "roe": dados_yf['roe'],
                "relatorio": empresa.relatorio,
                "data_atualizacao": empresa.data_atualizacao.isoformat() if empresa.data_atualizacao else None
            }), 200

        # 4. MÉTODO DELETE: VERIFICAR VÍNCULOS E EXCLUIR
        elif request.method == 'DELETE':

            id_empresa = empresa.id_empresa

            # Verifica se existem cotações vinculadas
            tem_cotacoes = db_session.query(Cotacao).filter(
                Cotacao.fk_id_empresa == id_empresa
            ).first()

            # Verifica se existem indicadores financeiros
            tem_indicadores = db_session.query(Indicador_financeiro).filter(
                Indicador_financeiro.fk_id_empresa == id_empresa
            ).first()

            # Verifica se existem investimentos em ações
            tem_investimentos = db_session.query(Investimento_acao).filter(
                Investimento_acao.fk_id_empresa == id_empresa
            ).first()

            # Verifica se existem itens de simulação
            tem_simulacoes = db_session.query(Item_simulacao).filter(
                Item_simulacao.fk_id_empresa == id_empresa
            ).first()

            # Impede a exclusão se houver histórico financeiro
            if any([
                tem_cotacoes,
                tem_indicadores,
                tem_investimentos,
                tem_simulacoes
            ]):
                return jsonify({
                    "erro": "Não é possível excluir esta empresa porque existem registros financeiros vinculados."
                }), 409

            # Remove os vínculos dos usuários com a empresa
            db_session.query(Usuario_empresa).filter(
                Usuario_empresa.fk_id_empresa == id_empresa
            ).delete(synchronize_session=False)

            # Exclui a empresa
            db_session.delete(empresa)
            db_session.commit()

            return jsonify({
                "mensagem": f"Empresa '{ticker_limpo}' deletada com sucesso!"
            }), 200

        return jsonify({
            "erro": "Método não permitido."
        }), 405

    except Exception:
        db_session.rollback()

        app.logger.exception(
            "Erro ao gerenciar empresa com ticker %s",
            ticker
        )

        return jsonify({
            "erro": "Erro interno ao gerenciar empresa."
        }), 500




@app.route('/investimentos_acoes', methods=['GET', 'POST'])
@jwt_required()
def api_investimentos_acoes():

    # 1. IDENTIFICA O USUÁRIO AUTENTICADO
    try:
        usuario_logado = int(get_jwt_identity())
    except (TypeError, ValueError):
        return jsonify({
            "erro": "Identificação do usuário inválida."
        }), 401

    # 2. MÉTODO POST: CADASTRAR INVESTIMENTO EM AÇÕES
    if request.method == 'POST':
        try:
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict):
                return jsonify({
                    "erro": "JSON inválido ou malformado."
                }), 400

            fk_id_investimento = dados.get('fk_id_investimento')
            num_acoes_raw = dados.get('num_acoes')

            if fk_id_investimento is None or num_acoes_raw is None:
                return jsonify({
                    "erro": "Os campos 'fk_id_investimento' e 'num_acoes' são obrigatórios."
                }), 400

            # Valida o ID do investimento
            if isinstance(fk_id_investimento, bool):
                return jsonify({"erro": "ID do investimento inválido."}), 400

            try:
                fk_id_investimento = int(fk_id_investimento)
            except (TypeError, ValueError):
                return jsonify({"erro": "ID do investimento inválido."}), 400

            if fk_id_investimento <= 0:
                return jsonify({"erro": "ID do investimento inválido."}), 400

            # Valida a quantidade de ações
            try:
                if isinstance(num_acoes_raw, bool):
                    raise InvalidOperation

                num_acoes = Decimal(str(num_acoes_raw))

                if not num_acoes.is_finite() or num_acoes <= 0:
                    raise InvalidOperation

            except (InvalidOperation, TypeError, ValueError):
                return jsonify({
                    "erro": "A quantidade de ações deve ser um número positivo válido."
                }), 400

            # 3. VERIFICA SE O INVESTIMENTO PERTENCE AO USUÁRIO
            investimento = db_session.query(Investimento).filter(
                Investimento.id_investimento == fk_id_investimento,
                Investimento.fk_id_usuario == usuario_logado
            ).first()

            if not investimento:
                return jsonify({
                    "erro": "Investimento não encontrado ou não pertence ao usuário autenticado."
                }), 404

            # 4. LOCALIZA A EMPRESA PELO ID OU TICKER
            fk_id_empresa = dados.get('fk_id_empresa')
            ticker_raw = dados.get('ticker')

            if fk_id_empresa is not None:

                if isinstance(fk_id_empresa, bool):
                    return jsonify({"erro": "ID da empresa inválido."}), 400

                try:
                    fk_id_empresa = int(fk_id_empresa)
                except (TypeError, ValueError):
                    return jsonify({"erro": "ID da empresa inválido."}), 400

                if fk_id_empresa <= 0:
                    return jsonify({"erro": "ID da empresa inválido."}), 400

                empresa = db_session.query(Empresa).filter(
                    Empresa.id_empresa == fk_id_empresa
                ).first()

            elif ticker_raw is not None:

                if not isinstance(ticker_raw, str):
                    return jsonify({"erro": "Ticker inválido."}), 400

                ticker = ticker_raw.strip().upper()

                if ticker.endswith('.SA'):
                    ticker = ticker[:-3]

                if not ticker or not ticker.isalnum() or not 4 <= len(ticker) <= 6:
                    return jsonify({"erro": "Ticker inválido."}), 400

                empresa = db_session.query(Empresa).filter(
                    Empresa.ticker == ticker
                ).first()

            else:
                return jsonify({
                    "erro": "Informe 'fk_id_empresa' ou 'ticker'."
                }), 400

            if not empresa:
                return jsonify({
                    "erro": "Empresa não encontrada no banco de dados. Cadastre-a primeiro."
                }), 404

            # 5. DEFINE E VALIDA O PREÇO DA AÇÃO
            preco_acao_raw = dados.get('preco_acao')

            if preco_acao_raw is None:
                preco_acao_raw = obter_preco_atual(empresa.ticker)

                if preco_acao_raw is None:
                    return jsonify({
                        "erro": f"Não foi possível obter o preço de '{empresa.ticker}'. Informe 'preco_acao' manualmente."
                    }), 400

            try:
                if isinstance(preco_acao_raw, bool):
                    raise InvalidOperation

                preco_acao = Decimal(str(preco_acao_raw))

                if not preco_acao.is_finite() or preco_acao <= 0:
                    raise InvalidOperation

            except (InvalidOperation, TypeError, ValueError):
                return jsonify({
                    "erro": "O preço da ação deve ser um número positivo válido."
                }), 400

            # 6. DEFINE E VALIDA O LOTE
            lote_raw = dados.get('lote')

            if lote_raw is None:
                lote = num_acoes / Decimal('100')
            else:
                try:
                    if isinstance(lote_raw, bool):
                        raise InvalidOperation

                    lote = Decimal(str(lote_raw))

                    if not lote.is_finite() or lote <= 0:
                        raise InvalidOperation

                except (InvalidOperation, TypeError, ValueError):
                    return jsonify({
                        "erro": "O lote deve ser um número positivo válido."
                    }), 400

            # 7. VALIDA A DATA DA COMPRA
            data_compra_str = dados.get('data_compra')

            if data_compra_str is not None:

                if not isinstance(data_compra_str, str) or not data_compra_str.strip():
                    return jsonify({
                        "erro": "Data de compra inválida."
                    }), 400

                try:
                    data_compra = datetime.fromisoformat(data_compra_str)

                except ValueError:
                    return jsonify({
                        "erro": "Formato de 'data_compra' inválido. Use YYYY-MM-DD ou YYYY-MM-DDTHH:MM:SS."
                    }), 400

            else:
                data_compra = datetime.now()

            # 8. CRIA O REGISTRO
            novo_investimento_acao = Investimento_acao(
                fk_id_empresa=empresa.id_empresa,
                fk_id_investimento=investimento.id_investimento,
                num_acoes=num_acoes,
                preco_acao=preco_acao,
                lote=lote,
                data_compra=data_compra
            )

            db_session.add(novo_investimento_acao)
            db_session.commit()

            valor_total = num_acoes * preco_acao

            return jsonify({
                "mensagem": "Investimento em ação registrado com sucesso!",
                "id_investimento_acao": novo_investimento_acao.id_investimento_acao,
                "empresa": empresa.nome_empresa,
                "ticker": empresa.ticker,
                "fk_id_investimento": novo_investimento_acao.fk_id_investimento,
                "num_acoes": float(num_acoes),
                "preco_acao": float(preco_acao),
                "lote": float(lote),
                "valor_total_investido": round(float(valor_total), 2),
                "data_compra": data_compra.isoformat()
            }), 201

        except Exception:
            db_session.rollback()

            app.logger.exception(
                "Erro ao cadastrar investimento em ações"
            )

            return jsonify({
                "erro": "Erro interno ao cadastrar investimento em ações."
            }), 500

    # 9. MÉTODO GET: LISTAR INVESTIMENTOS DO USUÁRIO

    page_raw = request.args.get('page', '1')

    try:
        page = int(page_raw)

        if page < 1:
            return jsonify({
                "erro": "A página deve ser maior que zero."
            }), 400

    except (TypeError, ValueError):
        return jsonify({
            "erro": "Número de página inválido."
        }), 400

    per_page = 10
    offset = (page - 1) * per_page

    fk_id_investimento = request.args.get('fk_id_investimento')

    if fk_id_investimento is not None:

        try:
            fk_id_investimento = int(fk_id_investimento)

            if fk_id_investimento <= 0:
                raise ValueError

        except (TypeError, ValueError):
            return jsonify({
                "erro": "ID do investimento inválido."
            }), 400

    try:
        # Consulta somente investimentos pertencentes ao usuário autenticado
        query = db_session.query(
            Investimento_acao,
            Empresa
        ).join(
            Empresa,
            Investimento_acao.fk_id_empresa == Empresa.id_empresa
        ).join(
            Investimento,
            Investimento_acao.fk_id_investimento == Investimento.id_investimento
        ).filter(
            Investimento.fk_id_usuario == usuario_logado
        )

        # Filtro opcional pelo investimento
        if fk_id_investimento is not None:
            query = query.filter(
                Investimento_acao.fk_id_investimento == fk_id_investimento
            )

        total_registros = query.count()

        total_pages = (total_registros + per_page - 1) // per_page

        resultados = query.order_by(
            Investimento_acao.data_compra.desc()
        ).offset(offset).limit(per_page).all()

        lista = [{
            "id_investimento_acao": inv.id_investimento_acao,
            "fk_id_investimento": inv.fk_id_investimento,
            "fk_id_empresa": inv.fk_id_empresa,
            "ticker": emp.ticker,
            "nome_empresa": emp.nome_empresa,
            "num_acoes": float(inv.num_acoes),
            "preco_acao": float(inv.preco_acao),
            "lote": float(inv.lote),
            "valor_total": round(
                float(inv.num_acoes) * float(inv.preco_acao), 2
            ),
            "data_compra": inv.data_compra.isoformat() if inv.data_compra else None
        } for inv, emp in resultados]

        return jsonify({
            "investimentos_acoes": lista,
            "current_page": page,
            "total_pages": total_pages,
            "total_registros": total_registros
        }), 200

    except Exception:
        app.logger.exception(
            "Erro ao listar investimentos em ações"
        )

        return jsonify({
            "erro": "Erro interno ao listar investimentos em ações."
        }), 500



@app.route('/investimentos_acoes/<int:id_investimento_acao>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_investimento_acao(id_investimento_acao):

    # 1. IDENTIFICA O USUÁRIO AUTENTICADO
    try:
        usuario_logado = int(get_jwt_identity())
    except (TypeError, ValueError):
        return jsonify({
            "erro": "Identificação do usuário inválida."
        }), 401

    try:
        # 2. LOCALIZA O REGISTRO E VERIFICA A PROPRIEDADE
        registro = db_session.query(Investimento_acao).join(
            Investimento,
            Investimento_acao.fk_id_investimento == Investimento.id_investimento
        ).filter(
            Investimento_acao.id_investimento_acao == id_investimento_acao,
            Investimento.fk_id_usuario == usuario_logado
        ).first()

        if not registro:
            return jsonify({
                "erro": "Investimento em ação não encontrado ou não pertence ao usuário autenticado."
            }), 404

        # 3. MÉTODO PUT: ATUALIZAR LANÇAMENTO
        if request.method == 'PUT':

            dados = request.get_json(silent=True)

            if not isinstance(dados, dict) or not dados:
                return jsonify({
                    "erro": "JSON inválido, malformado ou vazio."
                }), 400

            # Não permite alterar o investimento pai por esta rota
            if 'fk_id_investimento' in dados:
                return jsonify({
                    "erro": "Não é permitido alterar o investimento vinculado por esta rota."
                }), 400

            # Atualiza a empresa, se informada
            if 'fk_id_empresa' in dados:

                fk_id_empresa = dados['fk_id_empresa']

                if isinstance(fk_id_empresa, bool):
                    return jsonify({"erro": "ID da empresa inválido."}), 400

                try:
                    fk_id_empresa = int(fk_id_empresa)
                except (TypeError, ValueError):
                    return jsonify({"erro": "ID da empresa inválido."}), 400

                if fk_id_empresa <= 0:
                    return jsonify({"erro": "ID da empresa inválido."}), 400

                empresa = db_session.query(Empresa).filter(
                    Empresa.id_empresa == fk_id_empresa
                ).first()

                if not empresa:
                    return jsonify({
                        "erro": "Empresa informada não encontrada."
                    }), 404

                registro.fk_id_empresa = empresa.id_empresa

            # Valida a quantidade de ações
            if 'num_acoes' in dados:

                try:
                    valor = dados['num_acoes']

                    if isinstance(valor, bool):
                        raise InvalidOperation

                    num_acoes = Decimal(str(valor))

                    if not num_acoes.is_finite() or num_acoes <= 0:
                        raise InvalidOperation

                    registro.num_acoes = num_acoes

                    # Recalcula o lote se não for informado
                    if 'lote' not in dados:
                        registro.lote = num_acoes / Decimal('100')

                except (InvalidOperation, TypeError, ValueError):
                    return jsonify({
                        "erro": "A quantidade de ações deve ser um número positivo válido."
                    }), 400

            # Valida o preço da ação
            if 'preco_acao' in dados:

                try:
                    valor = dados['preco_acao']

                    if isinstance(valor, bool):
                        raise InvalidOperation

                    preco = Decimal(str(valor))

                    if not preco.is_finite() or preco <= 0:
                        raise InvalidOperation

                    registro.preco_acao = preco

                except (InvalidOperation, TypeError, ValueError):
                    return jsonify({
                        "erro": "O preço da ação deve ser um número positivo válido."
                    }), 400

            # Valida o lote
            if 'lote' in dados:

                try:
                    valor = dados['lote']

                    if isinstance(valor, bool):
                        raise InvalidOperation

                    lote = Decimal(str(valor))

                    if not lote.is_finite() or lote <= 0:
                        raise InvalidOperation

                    registro.lote = lote

                except (InvalidOperation, TypeError, ValueError):
                    return jsonify({
                        "erro": "O lote deve ser um número positivo válido."
                    }), 400

            # Valida a data da compra
            if 'data_compra' in dados:

                if not isinstance(dados['data_compra'], str) or not dados['data_compra'].strip():
                    return jsonify({
                        "erro": "Data de compra inválida."
                    }), 400

                try:
                    registro.data_compra = datetime.fromisoformat(
                        dados['data_compra']
                    )
                except ValueError:
                    return jsonify({
                        "erro": "Formato de data inválido. Use YYYY-MM-DD ou YYYY-MM-DDTHH:MM:SS."
                    }), 400

            db_session.commit()

            return jsonify({
                "mensagem": "Investimento em ação atualizado com sucesso!",
                "id_investimento_acao": registro.id_investimento_acao,
                "fk_id_empresa": registro.fk_id_empresa,
                "fk_id_investimento": registro.fk_id_investimento,
                "num_acoes": float(registro.num_acoes),
                "preco_acao": float(registro.preco_acao),
                "lote": float(registro.lote),
                "valor_total": round(
                    float(registro.num_acoes) * float(registro.preco_acao), 2
                ),
                "data_compra": registro.data_compra.isoformat()
            }), 200

        # 4. MÉTODO DELETE: EXCLUIR LANÇAMENTO
        elif request.method == 'DELETE':

            db_session.delete(registro)
            db_session.commit()

            return jsonify({
                "mensagem": "Investimento em ação deletado com sucesso!",
                "id_investimento_acao": id_investimento_acao
            }), 200

        return jsonify({
            "erro": "Método não permitido."
        }), 405

    except Exception:
        db_session.rollback()

        app.logger.exception(
            "Erro ao gerenciar investimento em ações ID %s",
            id_investimento_acao
        )

        return jsonify({
            "erro": "Erro interno ao gerenciar investimento em ações."
        }), 500



import math

def calcular_rendimento_renda_fixa(valor_investido, taxa_anual, tempo_anos):
    """
    Calcula juros compostos com taxa anual em porcentagem.

    Exemplo:
    taxa_anual = 12.5 representa 12,5% ao ano.
    """

    try:
        # 1. CONVERTE OS VALORES
        if any(isinstance(v, bool) for v in (
            valor_investido, taxa_anual, tempo_anos
        )):
            raise ValueError

        c = float(valor_investido)
        taxa = float(taxa_anual)
        t = float(tempo_anos)

        # 2. VALIDA OS DADOS
        if not all(math.isfinite(v) for v in (c, taxa, t)):
            raise ValueError

        if c <= 0:
            raise ValueError("O valor investido deve ser maior que zero.")

        if taxa < 0:
            raise ValueError("A taxa anual não pode ser negativa.")

        if t < 0:
            raise ValueError("O tempo não pode ser negativo.")

        # 3. CONVERTE A TAXA PERCENTUAL
        i = taxa / 100.0

        # 4. CALCULA OS JUROS COMPOSTOS
        valor_final = c * ((1 + i) ** t)

        if not math.isfinite(valor_final):
            raise ValueError("Resultado fora do limite numérico.")

        lucro = valor_final - c

        percentual_rentabilidade = (lucro / c) * 100

        # 5. RETORNA OS RESULTADOS
        return {
            "valor_final": round(valor_final, 2),
            "lucro": round(lucro, 2),
            "percentual_rentabilidade": round(percentual_rentabilidade, 2)
        }

    except (TypeError, ValueError, OverflowError) as erro:
        return {
            "erro": str(erro) if str(erro) else "Valores informados são inválidos."
        }

# ==========================================================
# FUNÇÕES AUXILIARES PARA RENDA FIXA
# ==========================================================

# Converte valores numéricos para Decimal.
# Isso reduz problemas de precisão em cálculos financeiros.
def converter_decimal(valor, campo, obrigatorio=True, minimo=None):
    if valor is None:
        if obrigatorio:
            raise ValueError(f"O campo '{campo}' é obrigatório.")
        return None

    try:
        numero = Decimal(str(valor))
    except (InvalidOperation, ValueError, TypeError):
        raise ValueError(f"O campo '{campo}' deve ser numérico.")

    if not numero.is_finite():
        raise ValueError(f"O campo '{campo}' possui um valor inválido.")

    if minimo is not None and numero < Decimal(str(minimo)):
        raise ValueError(f"O campo '{campo}' deve ser maior ou igual a {minimo}.")

    return numero


# Converte uma data recebida em texto para datetime.
def converter_data(valor, campo, obrigatorio=True):
    if not valor:
        if obrigatorio:
            raise ValueError(f"O campo '{campo}' é obrigatório.")
        return None

    if isinstance(valor, datetime):
        return valor

    try:
        # Aceita YYYY-MM-DD ou YYYY-MM-DDTHH:MM:SS.
        return datetime.fromisoformat(valor)
    except (ValueError, TypeError):
        raise ValueError(
            f"Data inválida em '{campo}'. Use YYYY-MM-DD ou YYYY-MM-DDTHH:MM:SS."
        )


# Converte um valor recebido para booleano.
# Não utiliza bool("false"), pois isso retornaria True.
def converter_booleano(valor, campo, padrao=False):
    if valor is None:
        return padrao

    if isinstance(valor, bool):
        return valor

    raise ValueError(f"O campo '{campo}' deve ser true ou false.")


# Calcula uma aplicação prefixada.
# A taxa é anual e informada em porcentagem.
# O cálculo utiliza os dias reais entre aplicação e vencimento.
def calcular_rendimento_renda_fixa(valor_investido, taxa_anual, dias):
    valor_investido = converter_decimal(
        valor_investido, "valor_investido", minimo=Decimal("0.01")
    )

    taxa_anual = converter_decimal(
        taxa_anual, "taxa", minimo=0
    )

    if dias <= 0:
        raise ValueError("O período da aplicação deve ser maior que zero.")

    taxa_decimal = float(taxa_anual / Decimal("100"))
    periodo_anos = dias / 365.0

    try:
        fator = math.pow(1 + taxa_decimal, periodo_anos)
    except (ValueError, OverflowError):
        raise ValueError("Não foi possível calcular o rendimento informado.")

    if not math.isfinite(fator):
        raise ValueError("O resultado do cálculo é inválido.")

    valor_final = (
        valor_investido * Decimal(str(fator))
    ).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

    lucro = (
        valor_final - valor_investido
    ).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

    percentual = (
        (lucro / valor_investido) * Decimal("100")
    ).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

    return {
        "lucro": lucro,
        "percentual_rentabilidade": percentual,
        "valor_final": valor_final
    }


# Prepara e valida os dados da aplicação.
# É utilizada tanto no POST quanto no PUT.
def preparar_dados_renda_fixa(dados, registro=None):
    dados_atuais = {}

    if registro:
        dados_atuais = {
            "tipo": registro.tipo,
            "indexador": registro.indexador,
            "modalidade_taxa": registro.modalidade_taxa,
            "taxa": registro.taxa,
            "valor_investido": registro.valor_investido,
            "data_aplicacao": registro.data_aplicacao,
            "data_vencimento": registro.data_vencimento,
            "data_carencia": registro.data_carencia,
            "liquidez": registro.liquidez,
            "emissor": registro.emissor,
            "codigo_titulo": registro.codigo_titulo,
            "convencao_calculo": registro.convencao_calculo,
            "cupom_semestral": registro.cupom_semestral,
            "percentual_indexador": registro.percentual_indexador,
            "taxa_custodia": registro.taxa_custodia,
            "taxa_administracao": registro.taxa_administracao
        }

    # Atualiza somente os campos enviados.
    campos = dict(dados_atuais)
    campos.update(dados)

    tipo = campos.get("tipo")
    indexador = campos.get("indexador")
    modalidade = campos.get("modalidade_taxa")
    liquidez = campos.get("liquidez")

    if not isinstance(tipo, str) or not tipo.strip():
        raise ValueError("O campo 'tipo' é obrigatório.")

    if not isinstance(liquidez, str) or not liquidez.strip():
        raise ValueError("O campo 'liquidez' é obrigatório.")

    if not isinstance(modalidade, str):
        raise ValueError("O campo 'modalidade_taxa' é obrigatório.")

    tipo = tipo.strip()
    indexador = str(indexador or "").strip().upper()
    modalidade = modalidade.strip().upper()
    liquidez = liquidez.strip().upper()

    # Nesta etapa, somente a modalidade prefixada está implementada.
    # Não aplicamos uma fórmula prefixada a CDI, IPCA ou SELIC.
    if modalidade != "PREFIXADA":
        raise ValueError(
            "Cálculo automático ainda não implementado para esta modalidade. "
            "Por enquanto, utilize modalidade_taxa='PREFIXADA' e "
            "indexador='PREFIXADO'."
        )

    if indexador != "PREFIXADO":
        raise ValueError(
            "Para modalidade PREFIXADA, utilize indexador='PREFIXADO'."
        )

    taxa = converter_decimal(
        campos.get("taxa"), "taxa", minimo=0
    )

    valor_investido = converter_decimal(
        campos.get("valor_investido"),
        "valor_investido",
        minimo=Decimal("0.01")
    )

    data_aplicacao = converter_data(
        campos.get("data_aplicacao"), "data_aplicacao"
    )

    data_vencimento = converter_data(
        campos.get("data_vencimento"), "data_vencimento"
    )

    data_carencia = converter_data(
        campos.get("data_carencia"), "data_carencia", obrigatorio=False
    )

    if data_vencimento <= data_aplicacao:
        raise ValueError(
            "A data de vencimento deve ser posterior à data de aplicação."
        )

    if data_carencia and data_carencia < data_aplicacao:
        raise ValueError(
            "A data de carência não pode ser anterior à aplicação."
        )

    if data_carencia and data_carencia > data_vencimento:
        raise ValueError(
            "A data de carência não pode ser posterior ao vencimento."
        )

    dias = (data_vencimento - data_aplicacao).days

    if dias <= 0:
        raise ValueError("O período da aplicação deve ser maior que zero.")

    # O modelo atual possui Numeric(20, 2) para tempo.
    tempo = (
        Decimal(dias) / Decimal("365")
    ).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

    calculo = calcular_rendimento_renda_fixa(
        valor_investido,
        taxa,
        dias
    )

    percentual_indexador = converter_decimal(
        campos.get("percentual_indexador"),
        "percentual_indexador",
        obrigatorio=False,
        minimo=0
    )

    taxa_custodia = converter_decimal(
        campos.get("taxa_custodia"),
        "taxa_custodia",
        obrigatorio=False,
        minimo=0
    )

    taxa_administracao = converter_decimal(
        campos.get("taxa_administracao"),
        "taxa_administracao",
        obrigatorio=False,
        minimo=0
    )

    cupom_semestral = converter_booleano(
        campos.get("cupom_semestral"),
        "cupom_semestral",
        padrao=False
    )

    return {
        "tipo": tipo,
        "indexador": indexador,
        "modalidade_taxa": modalidade,
        "taxa": taxa,
        "percentual_indexador": percentual_indexador,
        "tempo": tempo,
        "liquidez": liquidez,
        "data_aplicacao": data_aplicacao,
        "data_carencia": data_carencia,
        "data_vencimento": data_vencimento,
        "emissor": campos.get("emissor"),
        "codigo_titulo": campos.get("codigo_titulo"),
        "convencao_calculo": campos.get("convencao_calculo"),
        "cupom_semestral": cupom_semestral,
        "taxa_custodia": taxa_custodia,
        "taxa_administracao": taxa_administracao,
        "valor_investido": valor_investido,
        "lucro": calculo["lucro"],
        "percentual_rentabilidade": calculo["percentual_rentabilidade"],
        "valor_final": calculo["valor_final"]
    }


# Converte os dados do modelo para JSON.
def serializar_renda_fixa(rf):
    def numero(valor):
        return float(valor) if valor is not None else None

    return {
        "id_renda_fixa": rf.id_renda_fixa,
        "fk_id_investimento": rf.fk_id_investimento,
        "tipo": rf.tipo,
        "indexador": rf.indexador,
        "modalidade_taxa": rf.modalidade_taxa,
        "taxa": numero(rf.taxa),
        "percentual_indexador": numero(rf.percentual_indexador),
        "tempo": numero(rf.tempo),
        "liquidez": rf.liquidez,
        "data_aplicacao": rf.data_aplicacao.isoformat() if rf.data_aplicacao else None,
        "data_carencia": rf.data_carencia.isoformat() if rf.data_carencia else None,
        "data_vencimento": rf.data_vencimento.isoformat() if rf.data_vencimento else None,
        "emissor": rf.emissor,
        "codigo_titulo": rf.codigo_titulo,
        "convencao_calculo": rf.convencao_calculo,
        "cupom_semestral": rf.cupom_semestral,
        "taxa_custodia": numero(rf.taxa_custodia),
        "taxa_administracao": numero(rf.taxa_administracao),
        "valor_investido": numero(rf.valor_investido),
        "lucro": numero(rf.lucro),
        "percentual_rentabilidade": numero(rf.percentual_rentabilidade),
        "valor_final": numero(rf.valor_final)
    }

# ==========================================================
# CADASTRAR E LISTAR RENDA FIXA
# ==========================================================

@app.route('/rendas_fixas', methods=['GET', 'POST'])
@jwt_required()
def api_rendas_fixas():

    usuario_id = get_jwt_identity()

    # ======================================================
    # POST: CADASTRAR RENDA FIXA
    # ======================================================

    if request.method == 'POST':
        try:
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict):
                return jsonify({
                    "erro": "JSON inválido ou malformado."
                }), 400

            fk_id_investimento = dados.get("fk_id_investimento")

            if fk_id_investimento is None:
                return jsonify({
                    "erro": "O campo 'fk_id_investimento' é obrigatório."
                }), 400

            try:
                fk_id_investimento = int(fk_id_investimento)
            except (ValueError, TypeError):
                return jsonify({
                    "erro": "O ID do investimento deve ser um número inteiro."
                }), 400

            # Verifica se o investimento pertence ao usuário autenticado.
            investimento = db_session.query(Investimento).filter(
                Investimento.id_investimento == fk_id_investimento,
                Investimento.fk_id_usuario == int(usuario_id)
            ).first()

            if not investimento:
                return jsonify({
                    "erro": "Investimento não encontrado ou não pertence ao usuário."
                }), 404

            # Prepara e valida todos os dados.
            dados_renda = preparar_dados_renda_fixa(dados)

            nova_renda = Renda_fixa(
                fk_id_investimento=investimento.id_investimento,
                **dados_renda
            )

            db_session.add(nova_renda)
            db_session.commit()

            return jsonify({
                "mensagem": "Aplicação em renda fixa cadastrada com sucesso!",
                "renda_fixa": serializar_renda_fixa(nova_renda)
            }), 201

        except ValueError as e:
            db_session.rollback()
            return jsonify({"erro": str(e)}), 400

        except Exception:
            db_session.rollback()
            app.logger.exception("Erro ao cadastrar renda fixa.")
            return jsonify({
                "erro": "Erro interno ao cadastrar renda fixa."
            }), 500

    # ======================================================
    # GET: LISTAR RENDA FIXA DO USUÁRIO
    # ======================================================

    try:
        try:
            page = int(request.args.get("page", 1))
        except (ValueError, TypeError):
            return jsonify({
                "erro": "O parâmetro 'page' deve ser um número inteiro."
            }), 400

        if page < 1:
            return jsonify({
                "erro": "A página deve ser maior que zero."
            }), 400

        per_page = 10
        offset = (page - 1) * per_page

        query = db_session.query(Renda_fixa).join(
            Investimento,
            Renda_fixa.fk_id_investimento == Investimento.id_investimento
        ).filter(
            Investimento.fk_id_usuario == int(usuario_id)
        )

        fk_id_investimento = request.args.get("fk_id_investimento")

        if fk_id_investimento:
            try:
                fk_id_investimento = int(fk_id_investimento)
            except ValueError:
                return jsonify({
                    "erro": "O ID do investimento deve ser um número inteiro."
                }), 400

            query = query.filter(
                Renda_fixa.fk_id_investimento == fk_id_investimento
            )

        total_registros = query.count()
        total_pages = (total_registros + per_page - 1) // per_page

        resultados = query.order_by(
            Renda_fixa.data_vencimento.asc()
        ).offset(offset).limit(per_page).all()

        return jsonify({
            "rendas_fixas": [
                serializar_renda_fixa(rf) for rf in resultados
            ],
            "current_page": page,
            "per_page": per_page,
            "total_pages": total_pages,
            "total_registros": total_registros
        }), 200

    except Exception:
        app.logger.exception("Erro ao listar rendas fixas.")
        return jsonify({
            "erro": "Erro interno ao listar rendas fixas."
        }), 500

# ==========================================================
# ATUALIZAR E EXCLUIR RENDA FIXA
# ==========================================================

@app.route('/rendas_fixas/<int:id_renda_fixa>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_renda_fixa(id_renda_fixa):

    usuario_id = get_jwt_identity()

    # Busca somente aplicações vinculadas ao usuário autenticado.
    registro = db_session.query(Renda_fixa).join(
        Investimento,
        Renda_fixa.fk_id_investimento == Investimento.id_investimento
    ).filter(
        Renda_fixa.id_renda_fixa == id_renda_fixa,
        Investimento.fk_id_usuario == int(usuario_id)
    ).first()

    if not registro:
        return jsonify({
            "erro": "Renda fixa não encontrada ou não pertence ao usuário."
        }), 404

    # ======================================================
    # PUT: ATUALIZAR RENDA FIXA
    # ======================================================

    if request.method == 'PUT':
        try:
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict):
                return jsonify({
                    "erro": "JSON inválido ou malformado."
                }), 400

            # Permite alterar o investimento vinculado,
            # desde que ele também pertença ao usuário.
            novo_investimento_id = dados.get("fk_id_investimento")

            if novo_investimento_id is not None:
                try:
                    novo_investimento_id = int(novo_investimento_id)
                except (ValueError, TypeError):
                    return jsonify({
                        "erro": "O ID do investimento deve ser um número inteiro."
                    }), 400

                novo_investimento = db_session.query(Investimento).filter(
                    Investimento.id_investimento == novo_investimento_id,
                    Investimento.fk_id_usuario == int(usuario_id)
                ).first()

                if not novo_investimento:
                    return jsonify({
                        "erro": "O investimento informado não existe ou não pertence ao usuário."
                    }), 404

            # Valida os dados novos junto com os dados já cadastrados.
            dados_renda = preparar_dados_renda_fixa(
                dados,
                registro=registro
            )

            # Atualiza os campos permitidos.
            for campo, valor in dados_renda.items():
                setattr(registro, campo, valor)

            if novo_investimento_id is not None:
                registro.fk_id_investimento = novo_investimento_id

            db_session.commit()

            return jsonify({
                "mensagem": "Renda fixa atualizada com sucesso!",
                "renda_fixa": serializar_renda_fixa(registro)
            }), 200

        except ValueError as e:
            db_session.rollback()
            return jsonify({"erro": str(e)}), 400

        except Exception:
            db_session.rollback()
            app.logger.exception("Erro ao atualizar renda fixa.")
            return jsonify({
                "erro": "Erro interno ao atualizar renda fixa."
            }), 500

    # ======================================================
    # DELETE: EXCLUIR RENDA FIXA
    # ======================================================

    elif request.method == 'DELETE':
        try:
            db_session.delete(registro)
            db_session.commit()

            return jsonify({
                "mensagem": "Renda fixa excluída com sucesso!",
                "id_renda_fixa": id_renda_fixa
            }), 200

        except Exception:
            db_session.rollback()
            app.logger.exception("Erro ao excluir renda fixa.")
            return jsonify({
                "erro": "Erro interno ao excluir renda fixa."
            }), 500

# ==========================================================
# FUNÇÕES AUXILIARES DE COTAÇÕES
# ==========================================================

# Converte valores para Decimal e valida números.
def converter_valor_cotacao(valor, campo, casas=4, minimo=0):
    try:
        numero = Decimal(str(valor))
    except (InvalidOperation, ValueError, TypeError):
        raise ValueError(f"O campo '{campo}' deve ser numérico.")

    if not numero.is_finite():
        raise ValueError(f"O campo '{campo}' possui um valor inválido.")

    if numero < Decimal(str(minimo)):
        raise ValueError(f"O campo '{campo}' não pode ser menor que {minimo}.")

    formato = Decimal("1").scaleb(-casas)

    return numero.quantize(formato, rounding=ROUND_HALF_UP)


# Converte a data recebida para datetime.
def converter_data_cotacao(valor):
    if not valor:
        return datetime.now()

    try:
        return datetime.fromisoformat(valor)
    except (ValueError, TypeError):
        raise ValueError(
            "Data inválida. Utilize YYYY-MM-DD ou YYYY-MM-DDTHH:MM:SS."
        )


# Valida a coerência dos preços de abertura, fechamento, máxima e mínima.
def validar_precos_cotacao(abertura, fechamento, maximo, minimo):
    if maximo < abertura or maximo < fechamento or maximo < minimo:
        raise ValueError(
            "O preço máximo não pode ser menor que os demais preços."
        )

    if minimo > abertura or minimo > fechamento or minimo > maximo:
        raise ValueError(
            "O preço mínimo não pode ser maior que os demais preços."
        )


# Busca a cotação mais recente disponível no Yahoo Finance.
def buscar_cotacao_yahoo(ticker):
    codigo = ticker if ticker.endswith(".SA") else f"{ticker}.SA"

    try:
        acao = yf.Ticker(codigo)

        # Cinco dias ajudam a evitar falhas quando não há negociação hoje.
        historico = acao.history(period="5d", auto_adjust=False)

        if historico.empty:
            raise ValueError(
                f"Não foi possível encontrar cotações para '{ticker}'."
            )

        # Seleciona o último registro válido.
        historico = historico.dropna(
            subset=["Open", "High", "Low", "Close", "Volume"]
        )

        if historico.empty:
            raise ValueError(
                f"Não existem dados completos para '{ticker}'."
            )

        ultimo = historico.iloc[-1]

        data_indice = historico.index[-1]

        if hasattr(data_indice, "to_pydatetime"):
            data_cotacao = data_indice.to_pydatetime()
        else:
            data_cotacao = data_indice

        # Remove o fuso horário para compatibilidade com DateTime do SQLite.
        if getattr(data_cotacao, "tzinfo", None) is not None:
            data_cotacao = data_cotacao.replace(tzinfo=None)

        return {
            "preco_abertura": ultimo["Open"],
            "preco_fechamento": ultimo["Close"],
            "preco_maximo": ultimo["High"],
            "preco_minimo": ultimo["Low"],
            "volume_negociado": ultimo["Volume"],
            "data_cotacao": data_cotacao
        }

    except ValueError:
        raise

    except Exception:
        app.logger.exception(
            "Erro ao consultar cotação no Yahoo Finance: %s", ticker
        )
        raise ValueError(
            f"Não foi possível consultar a cotação de '{ticker}' no momento."
        )

# ==========================================================
# CADASTRAR E LISTAR COTAÇÕES
# ==========================================================

@app.route('/cotacoes', methods=['GET', 'POST'])
@jwt_required()
def api_cotacoes():

    # ======================================================
    # POST: CADASTRAR COTAÇÃO
    # ======================================================

    if request.method == 'POST':
        try:
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict):
                return jsonify({
                    "erro": "JSON inválido ou malformado."
                }), 400

            # Localiza a empresa pelo ID ou ticker.
            fk_id_empresa = dados.get("fk_id_empresa")
            ticker = dados.get("ticker")

            if fk_id_empresa is None and not ticker:
                return jsonify({
                    "erro": "Informe 'fk_id_empresa' ou 'ticker'."
                }), 400

            if fk_id_empresa is not None:
                try:
                    fk_id_empresa = int(fk_id_empresa)

                    if fk_id_empresa <= 0:
                        raise ValueError

                except (ValueError, TypeError):
                    return jsonify({
                        "erro": "O ID da empresa deve ser um inteiro positivo."
                    }), 400

                empresa = db_session.query(Empresa).filter(
                    Empresa.id_empresa == fk_id_empresa
                ).first()

            else:
                if not isinstance(ticker, str):
                    return jsonify({
                        "erro": "O ticker deve ser um texto."
                    }), 400

                ticker = ticker.strip().upper()

                if ticker.endswith(".SA"):
                    ticker = ticker[:-3]

                if not ticker:
                    return jsonify({
                        "erro": "Informe um ticker válido."
                    }), 400

                empresa = db_session.query(Empresa).filter(
                    Empresa.ticker == ticker
                ).first()

            if not empresa:
                return jsonify({
                    "erro": "Empresa não encontrada no banco de dados."
                }), 404

            # Verifica se todos os preços foram informados manualmente.
            campos_precos = [
                "preco_abertura",
                "preco_fechamento",
                "preco_maximo",
                "preco_minimo",
                "volume_negociado"
            ]

            valores_enviados = [
                dados.get(campo) is not None
                for campo in campos_precos
            ]

            # Não mistura valores manuais com valores do Yahoo Finance.
            if any(valores_enviados) and not all(valores_enviados):
                return jsonify({
                    "erro": (
                        "Informe todos os preços e o volume manualmente "
                        "ou deixe todos ausentes para consultar o Yahoo Finance."
                    )
                }), 400

            # Se todos foram enviados, utiliza os valores recebidos.
            if all(valores_enviados):
                valores = {
                    campo: dados[campo]
                    for campo in campos_precos
                }

                data_cotacao = converter_data_cotacao(
                    dados.get("data_cotacao")
                )

                origem = "MANUAL"

            # Caso contrário, busca os dados automaticamente.
            else:
                valores = buscar_cotacao_yahoo(empresa.ticker)

                data_cotacao = valores.pop("data_cotacao")

                origem = "YAHOO_FINANCE"

            # Validação dos valores numéricos.
            preco_abertura = converter_valor_cotacao(
                valores["preco_abertura"],
                "preco_abertura",
                casas=4,
                minimo=Decimal("0.0001")
            )

            preco_fechamento = converter_valor_cotacao(
                valores["preco_fechamento"],
                "preco_fechamento",
                casas=4,
                minimo=Decimal("0.0001")
            )

            preco_maximo = converter_valor_cotacao(
                valores["preco_maximo"],
                "preco_maximo",
                casas=4,
                minimo=Decimal("0.0001")
            )

            preco_minimo = converter_valor_cotacao(
                valores["preco_minimo"],
                "preco_minimo",
                casas=4,
                minimo=Decimal("0.0001")
            )

            volume_negociado = converter_valor_cotacao(
                valores["volume_negociado"],
                "volume_negociado",
                casas=2,
                minimo=0
            )

            # Confere a coerência entre os preços.
            validar_precos_cotacao(
                preco_abertura,
                preco_fechamento,
                preco_maximo,
                preco_minimo
            )

            # Cria o registro.
            nova_cotacao = Cotacao(
                fk_id_empresa=empresa.id_empresa,
                preco_abertura=preco_abertura,
                preco_fechamento=preco_fechamento,
                preco_maximo=preco_maximo,
                preco_minimo=preco_minimo,
                volume_negociado=volume_negociado,
                data_cotacao=data_cotacao
            )

            db_session.add(nova_cotacao)
            db_session.commit()

            return jsonify({
                "mensagem": "Cotação registrada com sucesso!",
                "origem": origem,
                "cotacao": {
                    "id_cotacao": nova_cotacao.id_cotacao,
                    "fk_id_empresa": empresa.id_empresa,
                    "ticker": empresa.ticker,
                    "preco_abertura": float(nova_cotacao.preco_abertura),
                    "preco_fechamento": float(nova_cotacao.preco_fechamento),
                    "preco_maximo": float(nova_cotacao.preco_maximo),
                    "preco_minimo": float(nova_cotacao.preco_minimo),
                    "volume_negociado": float(nova_cotacao.volume_negociado),
                    "data_cotacao": nova_cotacao.data_cotacao.isoformat()
                }
            }), 201

        except ValueError as e:
            db_session.rollback()
            return jsonify({
                "erro": str(e)
            }), 400

        except Exception:
            db_session.rollback()
            app.logger.exception("Erro ao cadastrar cotação.")

            return jsonify({
                "erro": "Erro interno ao cadastrar cotação."
            }), 500

    # ======================================================
    # GET: LISTAR COTAÇÕES
    # ======================================================

    try:
        # Validação da página.
        try:
            page = int(request.args.get("page", 1))
        except (ValueError, TypeError):
            return jsonify({
                "erro": "O parâmetro 'page' deve ser um número inteiro."
            }), 400

        if page < 1:
            return jsonify({
                "erro": "A página deve ser maior que zero."
            }), 400

        per_page = 10
        offset = (page - 1) * per_page

        # Consulta das cotações com suas empresas.
        query = db_session.query(Cotacao, Empresa).join(
            Empresa,
            Cotacao.fk_id_empresa == Empresa.id_empresa
        )

        # Filtro pelo ID da empresa.
        fk_id_empresa = request.args.get("fk_id_empresa")

        if fk_id_empresa:
            try:
                fk_id_empresa = int(fk_id_empresa)

                if fk_id_empresa <= 0:
                    raise ValueError

            except (ValueError, TypeError):
                return jsonify({
                    "erro": "O ID da empresa deve ser um inteiro positivo."
                }), 400

            query = query.filter(
                Cotacao.fk_id_empresa == fk_id_empresa
            )

        # Filtro pelo ticker.
        ticker = request.args.get("ticker")

        if ticker:
            ticker = ticker.strip().upper()

            if ticker.endswith(".SA"):
                ticker = ticker[:-3]

            query = query.filter(
                Empresa.ticker == ticker
            )

        # Paginação.
        total = query.count()
        total_pages = (total + per_page - 1) // per_page

        resultados = query.order_by(
            Cotacao.data_cotacao.desc(),
            Cotacao.id_cotacao.desc()
        ).offset(offset).limit(per_page).all()

        # Monta a resposta.
        lista = []

        for cotacao, empresa in resultados:
            lista.append({
                "id_cotacao": cotacao.id_cotacao,
                "fk_id_empresa": cotacao.fk_id_empresa,
                "ticker": empresa.ticker,
                "preco_abertura": float(cotacao.preco_abertura),
                "preco_fechamento": float(cotacao.preco_fechamento),
                "preco_maximo": float(cotacao.preco_maximo),
                "preco_minimo": float(cotacao.preco_minimo),
                "volume_negociado": float(cotacao.volume_negociado),
                "data_cotacao": cotacao.data_cotacao.isoformat()
            })

        return jsonify({
            "cotacoes": lista,
            "current_page": page,
            "per_page": per_page,
            "total_pages": total_pages,
            "total_registros": total
        }), 200

    except Exception:
        app.logger.exception("Erro ao listar cotações.")

        return jsonify({
            "erro": "Erro interno ao listar cotações."
        }), 500


# ==========================================================
# ATUALIZAR E EXCLUIR COTAÇÕES
# SOMENTE ADMINISTRADORES
# ==========================================================

@app.route('/cotacoes/<int:id_cotacao>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_cotacao(id_cotacao):

    try:
        # ==================================================
        # 1. IDENTIFICAÇÃO E AUTORIZAÇÃO
        # ==================================================

        usuario_id = get_jwt_identity()

        usuario = db_session.query(Usuario).filter(
            Usuario.id_usuario == int(usuario_id)
        ).first()

        if not usuario or usuario.perfil != "admin":
            return jsonify({
                "erro": "Acesso negado. Somente administradores podem gerenciar cotações."
            }), 403

        # ==================================================
        # 2. LOCALIZAÇÃO DA COTAÇÃO
        # ==================================================

        cotacao = db_session.query(Cotacao).filter(
            Cotacao.id_cotacao == id_cotacao
        ).first()

        if not cotacao:
            return jsonify({
                "erro": f"Cotação ID '{id_cotacao}' não encontrada."
            }), 404

        # ==================================================
        # PUT: ATUALIZAR COTAÇÃO
        # ==================================================

        if request.method == 'PUT':

            dados = request.get_json(silent=True)

            if not isinstance(dados, dict):
                return jsonify({
                    "erro": "JSON inválido ou malformado."
                }), 400

            # Campos numéricos permitidos para atualização.
            campos_precos = {
                "preco_abertura": 4,
                "preco_fechamento": 4,
                "preco_maximo": 4,
                "preco_minimo": 4,
                "volume_negociado": 2
            }

            # Primeiro reúne os valores atuais.
            # Assim, é possível atualizar somente um campo.
            valores = {
                "preco_abertura": cotacao.preco_abertura,
                "preco_fechamento": cotacao.preco_fechamento,
                "preco_maximo": cotacao.preco_maximo,
                "preco_minimo": cotacao.preco_minimo,
                "volume_negociado": cotacao.volume_negociado
            }

            # Valida os campos enviados sem alterar o banco ainda.
            for campo, casas in campos_precos.items():

                if campo in dados:

                    if dados[campo] is None:
                        return jsonify({
                            "erro": f"O campo '{campo}' não pode ser nulo."
                        }), 400

                    valores[campo] = converter_valor_cotacao(
                        dados[campo],
                        campo,
                        casas=casas,
                        minimo=(
                            0 if campo == "volume_negociado"
                            else Decimal("0.0001")
                        )
                    )

            # Verifica a coerência entre os preços.
            validar_precos_cotacao(
                valores["preco_abertura"],
                valores["preco_fechamento"],
                valores["preco_maximo"],
                valores["preco_minimo"]
            )

            # Valida a data, se ela foi enviada.
            nova_data = cotacao.data_cotacao

            if "data_cotacao" in dados:

                if not dados["data_cotacao"]:
                    return jsonify({
                        "erro": "A data da cotação não pode ser vazia."
                    }), 400

                nova_data = converter_data_cotacao(
                    dados["data_cotacao"]
                )

            # Somente depois de todas as validações,
            # atualiza os dados da cotação.
            cotacao.preco_abertura = valores["preco_abertura"]
            cotacao.preco_fechamento = valores["preco_fechamento"]
            cotacao.preco_maximo = valores["preco_maximo"]
            cotacao.preco_minimo = valores["preco_minimo"]
            cotacao.volume_negociado = valores["volume_negociado"]
            cotacao.data_cotacao = nova_data

            db_session.commit()

            return jsonify({
                "mensagem": "Cotação atualizada com sucesso!",
                "cotacao": {
                    "id_cotacao": cotacao.id_cotacao,
                    "fk_id_empresa": cotacao.fk_id_empresa,
                    "preco_abertura": float(cotacao.preco_abertura),
                    "preco_fechamento": float(cotacao.preco_fechamento),
                    "preco_maximo": float(cotacao.preco_maximo),
                    "preco_minimo": float(cotacao.preco_minimo),
                    "volume_negociado": float(cotacao.volume_negociado),
                    "data_cotacao": cotacao.data_cotacao.isoformat()
                }
            }), 200

        # ==================================================
        # DELETE: EXCLUIR COTAÇÃO
        # ==================================================

        elif request.method == 'DELETE':

            db_session.delete(cotacao)
            db_session.commit()

            return jsonify({
                "mensagem": "Cotação excluída com sucesso!",
                "id_cotacao": id_cotacao
            }), 200

    except ValueError as e:
        db_session.rollback()

        return jsonify({
            "erro": str(e)
        }), 400

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao gerenciar cotação.")

        return jsonify({
            "erro": "Erro interno ao gerenciar cotação."
        }), 500

    return jsonify({
        "erro": "Método não permitido."
    }), 405



@app.route('/indicadores', methods=['GET', 'POST'])
@jwt_required()
def api_indicadores():

    # ==========================================================
    # MÉTODO POST: CADASTRAR INDICADORES FINANCEIROS
    # SOMENTE ADMINISTRADORES
    # ==========================================================

    if request.method == 'POST':

        try:
            # 1. IDENTIFICAÇÃO E AUTORIZAÇÃO

            usuario_id = get_jwt_identity()

            usuario = db_session.query(Usuario).filter(
                Usuario.id_usuario == int(usuario_id)
            ).first()

            if not usuario or usuario.perfil != "admin":
                return jsonify({
                    "erro": "Acesso negado. Somente administradores podem cadastrar indicadores."
                }), 403

            # 2. RECEBENDO OS DADOS

            dados = request.get_json(silent=True)

            if not isinstance(dados, dict):
                return jsonify({
                    "erro": "JSON inválido ou malformado."
                }), 400

            # 3. IDENTIFICANDO A EMPRESA

            fk_id_empresa = dados.get('fk_id_empresa')

            ticker = (
                dados.get('ticker') or ''
            ).strip().upper()

            if ticker.endswith('.SA'):
                ticker = ticker[:-3]

            if fk_id_empresa is not None:

                try:
                    fk_id_empresa = int(fk_id_empresa)

                    if fk_id_empresa <= 0:
                        raise ValueError

                except (ValueError, TypeError):
                    return jsonify({
                        "erro": "O ID da empresa deve ser um número inteiro positivo."
                    }), 400

                empresa = db_session.query(Empresa).filter(
                    Empresa.id_empresa == fk_id_empresa
                ).first()

            elif ticker:

                empresa = db_session.query(Empresa).filter(
                    Empresa.ticker == ticker
                ).first()

            else:
                return jsonify({
                    "erro": "Informe 'fk_id_empresa' ou 'ticker'."
                }), 400

            if not empresa:
                return jsonify({
                    "erro": "Empresa não encontrada no banco de dados."
                }), 404

            # 4. CONVERSÃO E VALIDAÇÃO DOS VALORES

            def converter_indicador(valor, campo, minimo=None):

                try:
                    numero = Decimal(str(valor))

                    if not numero.is_finite():
                        raise ValueError

                    if minimo is not None and numero < minimo:
                        raise ValueError

                    return numero

                except (InvalidOperation, ValueError, TypeError):
                    raise ValueError(
                        f"O campo '{campo}' possui um valor inválido."
                    )

            # 5. BUSCA AUTOMÁTICA NO YAHOO FINANCE

            campos_yahoo = {
                "roe": ("returnOnEquity", True),
                "roa": ("returnOnAssets", True),
                "payout": ("payoutRatio", True),
                "divida": ("totalDebt", False),
                "patrimonio": ("totalStockholderEquity", False),
                "lucro_liquido": ("netIncomeToCommon", False)
            }

            info = {}

            try:
                acao = yf.Ticker(f"{empresa.ticker}.SA")
                info = acao.info or {}

            except Exception:
                app.logger.exception(
                    "Falha ao consultar indicadores no Yahoo Finance."
                )

            # 6. PREPARAÇÃO DOS INDICADORES

            valores = {}

            for campo, (campo_yahoo, percentual) in campos_yahoo.items():

                if dados.get(campo) is not None:

                    valor = dados[campo]

                else:

                    valor_yahoo = info.get(campo_yahoo)

                    if valor_yahoo is None:
                        valor = 0

                    else:
                        valor = valor_yahoo

                        if percentual:
                            valor = Decimal(str(valor)) * Decimal("100")

                valores[campo] = converter_indicador(
                    valor,
                    campo,
                    minimo=Decimal("0") if campo == "divida" else None
                )

            # ROIC não possui fallback automático nesta implementação.
            roic = converter_indicador(
                dados.get('roic', 0),
                'roic'
            )

            # 7. CADASTRANDO O INDICADOR

            novo_indicador = Indicador_financeiro(
                fk_id_empresa=empresa.id_empresa,
                roic=roic,
                roe=valores["roe"],
                roa=valores["roa"],
                divida=valores["divida"],
                patrimonio=valores["patrimonio"],
                lucro_liquido=valores["lucro_liquido"],
                payout=valores["payout"]
            )

            db_session.add(novo_indicador)
            db_session.commit()

            # 8. RETORNO

            return jsonify({
                "mensagem": "Indicadores financeiros registrados com sucesso!",
                "id_indicador": novo_indicador.id_indicador,
                "ticker": empresa.ticker,
                "roic": float(novo_indicador.roic),
                "roe": float(novo_indicador.roe),
                "roa": float(novo_indicador.roa),
                "divida": float(novo_indicador.divida),
                "patrimonio": float(novo_indicador.patrimonio),
                "lucro_liquido": float(novo_indicador.lucro_liquido),
                "payout": float(novo_indicador.payout),
                "data_adicao": (
                    novo_indicador.data_adicao.isoformat()
                    if novo_indicador.data_adicao else None
                )
            }), 201

        except ValueError as e:

            db_session.rollback()

            return jsonify({
                "erro": str(e)
            }), 400

        except Exception:

            db_session.rollback()

            app.logger.exception(
                "Erro ao cadastrar indicadores financeiros."
            )

            return jsonify({
                "erro": "Erro interno ao cadastrar indicadores financeiros."
            }), 500

    # ==========================================================
    # MÉTODO GET: LISTAR INDICADORES FINANCEIROS
    # USUÁRIOS AUTENTICADOS
    # ==========================================================

    try:

        # 1. PAGINAÇÃO

        page = request.args.get('page', default=1, type=int)

        per_page = 10

        if page is None or page < 1:
            return jsonify({
                "erro": "O número da página deve ser maior que zero."
            }), 400

        offset = (page - 1) * per_page

        # 2. FILTRO POR EMPRESA

        fk_id_empresa = request.args.get(
            'fk_id_empresa',
            type=int
        )

        if request.args.get('fk_id_empresa') is not None:

            if fk_id_empresa is None or fk_id_empresa <= 0:
                return jsonify({
                    "erro": "O ID da empresa informado é inválido."
                }), 400

        # 3. CONSULTA AO BANCO

        query = db_session.query(
            Indicador_financeiro,
            Empresa
        ).join(
            Empresa,
            Indicador_financeiro.fk_id_empresa == Empresa.id_empresa
        )

        if fk_id_empresa is not None:

            query = query.filter(
                Indicador_financeiro.fk_id_empresa == fk_id_empresa
            )

        # 4. CONTAGEM E PAGINAÇÃO

        total = query.count()

        total_pages = (
            (total + per_page - 1) // per_page
        )

        resultados = query.order_by(
            Indicador_financeiro.data_adicao.desc(),
            Indicador_financeiro.id_indicador.desc()
        ).offset(
            offset
        ).limit(
            per_page
        ).all()

        # 5. ORGANIZAÇÃO DOS RESULTADOS

        lista = []

        for ind, emp in resultados:

            lista.append({
                "id_indicador": ind.id_indicador,
                "fk_id_empresa": ind.fk_id_empresa,
                "ticker": emp.ticker,
                "roic": float(ind.roic),
                "roe": float(ind.roe),
                "roa": float(ind.roa),
                "divida": float(ind.divida),
                "patrimonio": float(ind.patrimonio),
                "lucro_liquido": float(ind.lucro_liquido),
                "payout": float(ind.payout),
                "data_adicao": (
                    ind.data_adicao.isoformat()
                    if ind.data_adicao else None
                )
            })

        # 6. RESPOSTA

        return jsonify({
            "indicadores": lista,
            "current_page": page,
            "per_page": per_page,
            "total_pages": total_pages,
            "total_registros": total
        }), 200

    except Exception:

        app.logger.exception(
            "Erro ao listar indicadores financeiros."
        )

        return jsonify({
            "erro": "Erro interno ao listar indicadores financeiros."
        }), 500



@app.route('/indicadores/<int:id_indicador>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_indicador(id_indicador):

    try:
        # ==========================================================
        # 1. IDENTIFICAÇÃO E AUTORIZAÇÃO
        # SOMENTE ADMINISTRADORES
        # ==========================================================

        usuario_id = get_jwt_identity()

        usuario = db_session.query(Usuario).filter(
            Usuario.id_usuario == int(usuario_id)
        ).first()

        if not usuario or usuario.perfil != "admin":
            return jsonify({
                "erro": "Acesso negado. Somente administradores podem gerenciar indicadores."
            }), 403

        # ==========================================================
        # 2. LOCALIZANDO O INDICADOR
        # ==========================================================

        indicador = db_session.query(Indicador_financeiro).filter(
            Indicador_financeiro.id_indicador == id_indicador
        ).first()

        if not indicador:
            return jsonify({
                "erro": f"Indicador ID '{id_indicador}' não encontrado."
            }), 404

        # ==========================================================
        # MÉTODO PUT: ATUALIZAR INDICADOR
        # ==========================================================

        if request.method == 'PUT':

            # 3. RECEBENDO OS DADOS

            dados = request.get_json(silent=True)

            if not isinstance(dados, dict) or not dados:
                return jsonify({
                    "erro": "Informe os dados em um JSON válido para atualizar o indicador."
                }), 400

            # 4. CAMPOS PERMITIDOS PARA ATUALIZAÇÃO

            campos_permitidos = [
                'roic',
                'roe',
                'roa',
                'divida',
                'patrimonio',
                'lucro_liquido',
                'payout'
            ]

            campos_recebidos = [
                campo for campo in dados
                if campo in campos_permitidos
            ]

            if not campos_recebidos:
                return jsonify({
                    "erro": "Nenhum campo válido foi informado para atualização."
                }), 400

            # 5. VALIDANDO OS VALORES

            valores_convertidos = {}

            for campo in campos_recebidos:

                valor = dados[campo]

                if valor is None:
                    return jsonify({
                        "erro": f"O campo '{campo}' não pode ser nulo."
                    }), 400

                try:
                    numero = Decimal(str(valor))

                    if not numero.is_finite():
                        raise ValueError

                    # Dívida não pode ser negativa.
                    if campo == 'divida' and numero < 0:
                        return jsonify({
                            "erro": "O campo 'divida' não pode ser negativo."
                        }), 400

                    valores_convertidos[campo] = numero

                except (InvalidOperation, ValueError, TypeError):
                    return jsonify({
                        "erro": f"O campo '{campo}' deve possuir um valor numérico válido."
                    }), 400

            # 6. APLICANDO AS ALTERAÇÕES

            for campo, valor in valores_convertidos.items():
                setattr(indicador, campo, valor)

            # 7. SALVANDO NO BANCO

            db_session.commit()

            return jsonify({
                "mensagem": "Indicador atualizado com sucesso!",
                "id_indicador": indicador.id_indicador,
                "fk_id_empresa": indicador.fk_id_empresa,
                "roic": float(indicador.roic),
                "roe": float(indicador.roe),
                "roa": float(indicador.roa),
                "divida": float(indicador.divida),
                "patrimonio": float(indicador.patrimonio),
                "lucro_liquido": float(indicador.lucro_liquido),
                "payout": float(indicador.payout),
                "data_adicao": (
                    indicador.data_adicao.isoformat()
                    if indicador.data_adicao else None
                )
            }), 200

        # ==========================================================
        # MÉTODO DELETE: EXCLUIR INDICADOR
        # ==========================================================

        elif request.method == 'DELETE':

            db_session.delete(indicador)
            db_session.commit()

            return jsonify({
                "mensagem": f"Indicador ID '{id_indicador}' deletado com sucesso!"
            }), 200

    except Exception:

        db_session.rollback()

        app.logger.exception(
            "Erro ao gerenciar indicador financeiro."
        )

        return jsonify({
            "erro": "Erro interno ao gerenciar indicador financeiro."
        }), 500




@app.route('/historicos_investimentos', methods=['GET', 'POST'])
@jwt_required()
def api_historicos_investimentos():

    try:
        # ==========================================================
        # 1. IDENTIFICAÇÃO DO USUÁRIO
        # ==========================================================

        usuario_id = get_jwt_identity()

        usuario = db_session.query(Usuario).filter(
            Usuario.id_usuario == int(usuario_id)
        ).first()

        if not usuario:
            return jsonify({
                "erro": "Usuário não encontrado."
            }), 404

        # Verifica se o usuário é administrador.
        eh_admin = usuario.perfil == "admin"

        # ==========================================================
        # MÉTODO POST: REGISTRAR HISTÓRICO
        # ==========================================================

        if request.method == 'POST':

            dados = request.get_json(silent=True)

            if not isinstance(dados, dict):
                return jsonify({
                    "erro": "JSON inválido ou malformado."
                }), 400

            # 2. VALIDANDO O ID DO INVESTIMENTO

            fk_id_investimento = dados.get('fk_id_investimento')

            try:
                fk_id_investimento = int(fk_id_investimento)

                if fk_id_investimento <= 0:
                    raise ValueError

            except (ValueError, TypeError):
                return jsonify({
                    "erro": "Informe um ID de investimento válido."
                }), 400

            # 3. LOCALIZANDO O INVESTIMENTO

            investimento = db_session.query(Investimento).filter(
                Investimento.id_investimento == fk_id_investimento
            ).first()

            if not investimento:
                return jsonify({
                    "erro": "Investimento não encontrado."
                }), 404

            # 4. VERIFICANDO A PROPRIEDADE

            if not eh_admin and investimento.fk_id_usuario != usuario.id_usuario:
                return jsonify({
                    "erro": "Acesso negado. Este investimento não pertence ao usuário."
                }), 403

            # 5. VALIDANDO OS VALORES

            def converter_valor_historico(valor, campo, minimo=None):

                try:
                    numero = Decimal(str(valor))

                    if not numero.is_finite():
                        raise ValueError

                    if minimo is not None and numero < minimo:
                        raise ValueError

                    return numero.quantize(Decimal("0.01"))

                except (InvalidOperation, ValueError, TypeError):
                    raise ValueError(
                        f"O campo '{campo}' possui um valor inválido."
                    )

            valor_atual = converter_valor_historico(
                dados.get('valor_atual'),
                'valor_atual',
                Decimal("0")
            )

            valor_investido = converter_valor_historico(
                dados.get('valor_investido'),
                'valor_investido',
                Decimal("0.01")
            )

            # 6. BUSCANDO O HISTÓRICO ANTERIOR

            ultimo_hist = db_session.query(
                Historico_investimento
            ).filter(
                Historico_investimento.fk_id_investimento == fk_id_investimento
            ).order_by(
                Historico_investimento.data_registro.desc(),
                Historico_investimento.id_historico_investimento.desc()
            ).first()

            # O primeiro histórico utiliza o valor investido como referência.
            valor_anterior = (
                Decimal(str(ultimo_hist.valor_atual))
                if ultimo_hist
                else valor_investido
            )

            # 7. CALCULANDO LUCRO E RENTABILIDADE

            lucro = (valor_atual - valor_investido).quantize(
                Decimal("0.01")
            )

            rentabilidade = (
                (lucro / valor_investido) * Decimal("100")
            ).quantize(Decimal("0.01"))

            # 8. CRIANDO O REGISTRO

            novo_hist = Historico_investimento(
                fk_id_investimento=fk_id_investimento,
                valor_atual=valor_atual,
                valor_anterior=valor_anterior,
                valor_investido=valor_investido,
                lucro=lucro,
                rentabilidade_percentual=rentabilidade
            )

            db_session.add(novo_hist)
            db_session.commit()

            return jsonify({
                "mensagem": "Histórico de investimento registrado com sucesso!",
                "id_historico_investimento": novo_hist.id_historico_investimento,
                "fk_id_investimento": novo_hist.fk_id_investimento,
                "valor_atual": float(novo_hist.valor_atual),
                "valor_anterior": float(novo_hist.valor_anterior),
                "valor_investido": float(novo_hist.valor_investido),
                "lucro": float(novo_hist.lucro),
                "rentabilidade_percentual": float(
                    novo_hist.rentabilidade_percentual
                ),
                "data_registro": (
                    novo_hist.data_registro.isoformat()
                    if novo_hist.data_registro else None
                )
            }), 201

        # ==========================================================
        # MÉTODO GET: LISTAR HISTÓRICOS
        # ==========================================================

        # 9. PAGINAÇÃO

        page = request.args.get('page', default=1, type=int)
        per_page = 10

        if page is None or page < 1:
            return jsonify({
                "erro": "A página deve ser maior que zero."
            }), 400

        offset = (page - 1) * per_page

        # 10. CONSULTA DOS HISTÓRICOS

        query = db_session.query(
            Historico_investimento
        ).join(
            Investimento,
            Historico_investimento.fk_id_investimento ==
            Investimento.id_investimento
        )

        # Usuários comuns só visualizam os próprios históricos.
        if not eh_admin:
            query = query.filter(
                Investimento.fk_id_usuario == usuario.id_usuario
            )

        # Filtro opcional por investimento.
        fk_id_investimento = request.args.get(
            'fk_id_investimento',
            type=int
        )

        if request.args.get('fk_id_investimento') is not None:

            if fk_id_investimento is None or fk_id_investimento <= 0:
                return jsonify({
                    "erro": "ID de investimento inválido."
                }), 400

            query = query.filter(
                Historico_investimento.fk_id_investimento ==
                fk_id_investimento
            )

        # 11. CONTAGEM E ORDENAÇÃO

        total = query.count()

        total_pages = (total + per_page - 1) // per_page

        resultados = query.order_by(
            Historico_investimento.data_registro.desc(),
            Historico_investimento.id_historico_investimento.desc()
        ).offset(
            offset
        ).limit(
            per_page
        ).all()

        # 12. ORGANIZAÇÃO DOS RESULTADOS

        lista = []

        for h in resultados:

            lista.append({
                "id_historico_investimento": h.id_historico_investimento,
                "fk_id_investimento": h.fk_id_investimento,
                "valor_atual": float(h.valor_atual),
                "valor_anterior": float(h.valor_anterior),
                "valor_investido": float(h.valor_investido),
                "lucro": float(h.lucro),
                "rentabilidade_percentual": float(
                    h.rentabilidade_percentual
                ),
                "data_registro": (
                    h.data_registro.isoformat()
                    if h.data_registro else None
                )
            })

        return jsonify({
            "historicos_investimentos": lista,
            "current_page": page,
            "per_page": per_page,
            "total_pages": total_pages,
            "total_registros": total
        }), 200

    except ValueError as e:

        db_session.rollback()

        return jsonify({
            "erro": str(e)
        }), 400

    except Exception:

        db_session.rollback()

        app.logger.exception(
            "Erro ao gerenciar históricos de investimentos."
        )

        return jsonify({
            "erro": "Erro interno ao processar históricos de investimentos."
        }), 500




@app.route('/historicos_investimentos/<int:id_hist>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_historico_investimento(id_hist):

    try:
        # ==========================================================
        # 1. IDENTIFICAÇÃO E AUTORIZAÇÃO
        # ==========================================================

        usuario_id = get_jwt_identity()

        usuario = db_session.query(Usuario).filter(
            Usuario.id_usuario == int(usuario_id)
        ).first()

        if not usuario:
            return jsonify({
                "erro": "Usuário não encontrado."
            }), 404

        eh_admin = usuario.perfil == "admin"

        # ==========================================================
        # 2. LOCALIZANDO O HISTÓRICO
        # ==========================================================

        hist = db_session.query(
            Historico_investimento
        ).filter_by(
            id_historico_investimento=id_hist
        ).first()

        if not hist:
            return jsonify({
                "erro": "Histórico não encontrado."
            }), 404

        # ==========================================================
        # 3. VERIFICANDO A PROPRIEDADE DO INVESTIMENTO
        # ==========================================================

        investimento = db_session.query(Investimento).filter(
            Investimento.id_investimento == hist.fk_id_investimento
        ).first()

        if not investimento:
            return jsonify({
                "erro": "Investimento vinculado ao histórico não encontrado."
            }), 404

        if not eh_admin and investimento.fk_id_usuario != usuario.id_usuario:
            return jsonify({
                "erro": "Acesso negado. Este histórico não pertence ao usuário."
            }), 403

        # ==========================================================
        # MÉTODO PUT: ATUALIZAR HISTÓRICO
        # ==========================================================

        if request.method == 'PUT':

            # 4. RECEBENDO OS DADOS

            dados = request.get_json(silent=True)

            if not isinstance(dados, dict) or not dados:
                return jsonify({
                    "erro": "Informe os dados em um JSON válido."
                }), 400

            campos_permitidos = [
                'valor_atual',
                'valor_anterior',
                'valor_investido'
            ]

            campos_recebidos = [
                campo for campo in dados
                if campo in campos_permitidos
            ]

            if not campos_recebidos:
                return jsonify({
                    "erro": "Nenhum campo válido foi informado para atualização."
                }), 400

            # 5. CONVERSÃO E VALIDAÇÃO DOS VALORES

            def converter_valor(valor, campo, minimo=None):

                try:
                    numero = Decimal(str(valor))

                    if not numero.is_finite():
                        raise ValueError

                    if minimo is not None and numero < minimo:
                        raise ValueError

                    return numero.quantize(Decimal("0.01"))

                except (InvalidOperation, ValueError, TypeError):
                    raise ValueError(
                        f"O campo '{campo}' possui um valor inválido."
                    )

            valores = {
                'valor_atual': Decimal(str(hist.valor_atual)),
                'valor_anterior': Decimal(str(hist.valor_anterior)),
                'valor_investido': Decimal(str(hist.valor_investido))
            }

            for campo in campos_recebidos:

                if dados[campo] is None:
                    return jsonify({
                        "erro": f"O campo '{campo}' não pode ser nulo."
                    }), 400

                minimo = (
                    Decimal("0.01")
                    if campo == 'valor_investido'
                    else Decimal("0")
                )

                valores[campo] = converter_valor(
                    dados[campo],
                    campo,
                    minimo
                )

            # 6. RECALCULANDO LUCRO E RENTABILIDADE

            lucro = (
                valores['valor_atual'] -
                valores['valor_investido']
            ).quantize(Decimal("0.01"))

            rentabilidade = (
                (lucro / valores['valor_investido']) *
                Decimal("100")
            ).quantize(Decimal("0.01"))

            # 7. APLICANDO AS ALTERAÇÕES

            hist.valor_atual = valores['valor_atual']
            hist.valor_anterior = valores['valor_anterior']
            hist.valor_investido = valores['valor_investido']
            hist.lucro = lucro
            hist.rentabilidade_percentual = rentabilidade

            # 8. SALVANDO NO BANCO

            db_session.commit()

            return jsonify({
                "mensagem": "Histórico atualizado com sucesso!",
                "id_historico_investimento": hist.id_historico_investimento,
                "fk_id_investimento": hist.fk_id_investimento,
                "valor_atual": float(hist.valor_atual),
                "valor_anterior": float(hist.valor_anterior),
                "valor_investido": float(hist.valor_investido),
                "lucro": float(hist.lucro),
                "rentabilidade_percentual": float(
                    hist.rentabilidade_percentual
                ),
                "data_registro": (
                    hist.data_registro.isoformat()
                    if hist.data_registro else None
                )
            }), 200

        # ==========================================================
        # MÉTODO DELETE: EXCLUIR HISTÓRICO
        # ==========================================================

        elif request.method == 'DELETE':

            db_session.delete(hist)
            db_session.commit()

            return jsonify({
                "mensagem": "Histórico deletado com sucesso!",
                "id_historico_investimento": id_hist
            }), 200

    except ValueError as e:

        db_session.rollback()

        return jsonify({
            "erro": str(e)
        }), 400

    except Exception:

        db_session.rollback()

        app.logger.exception(
            "Erro ao gerenciar histórico de investimento."
        )

        return jsonify({
            "erro": "Erro interno ao gerenciar histórico de investimento."
        }), 500


@app.route('/historicos_carteiras', methods=['GET', 'POST'])
@jwt_required()
def api_historicos_carteiras():

    try:
        # ==========================================================
        # 1. IDENTIFICAÇÃO E AUTORIZAÇÃO
        # ==========================================================

        usuario_id = get_jwt_identity()

        usuario = db_session.query(Usuario).filter(
            Usuario.id_usuario == int(usuario_id)
        ).first()

        if not usuario:
            return jsonify({
                "erro": "Usuário não encontrado."
            }), 404

        eh_admin = usuario.perfil == "admin"

        # ==========================================================
        # MÉTODO POST: REGISTRAR HISTÓRICO DA CARTEIRA
        # ==========================================================

        if request.method == 'POST':

            # 2. RECEBENDO OS DADOS

            dados = request.get_json(silent=True)

            if not isinstance(dados, dict):
                return jsonify({
                    "erro": "JSON inválido ou malformado."
                }), 400

            fk_id_investimento = dados.get('fk_id_investimento')

            try:
                fk_id_investimento = int(fk_id_investimento)

                if fk_id_investimento <= 0:
                    raise ValueError

            except (ValueError, TypeError):
                return jsonify({
                    "erro": "Informe um ID de investimento válido."
                }), 400

            # 3. LOCALIZANDO O INVESTIMENTO

            investimento = db_session.query(Investimento).filter(
                Investimento.id_investimento == fk_id_investimento
            ).first()

            if not investimento:
                return jsonify({
                    "erro": "Investimento não encontrado."
                }), 404

            # 4. VERIFICANDO A PROPRIEDADE

            if not eh_admin and investimento.fk_id_usuario != usuario.id_usuario:
                return jsonify({
                    "erro": "Acesso negado. Este investimento não pertence ao usuário."
                }), 403

            # 5. FUNÇÃO DE CONVERSÃO NUMÉRICA

            def converter_decimal(valor, campo):

                try:
                    numero = Decimal(str(valor))

                    if not numero.is_finite():
                        raise ValueError

                    return numero

                except (InvalidOperation, ValueError, TypeError):
                    raise ValueError(
                        f"Valor inválido encontrado no campo '{campo}'."
                    )

            # ======================================================
            # 6. CONSOLIDANDO OS INVESTIMENTOS EM AÇÕES
            # ======================================================

            acoes = db_session.query(
                Investimento_acao,
                Empresa
            ).join(
                Empresa,
                Investimento_acao.fk_id_empresa == Empresa.id_empresa
            ).filter(
                Investimento_acao.fk_id_investimento == fk_id_investimento
            ).all()

            qtd_total_acoes = Decimal("0")
            custo_total_acoes = Decimal("0")
            valor_atual_acoes = Decimal("0")

            for inv_acao, emp in acoes:

                qtd = converter_decimal(
                    inv_acao.num_acoes,
                    'num_acoes'
                )

                preco_compra = converter_decimal(
                    inv_acao.preco_acao,
                    'preco_acao'
                )

                if qtd < 0 or preco_compra < 0:
                    raise ValueError(
                        "Quantidade de ações e preço de compra não podem ser negativos."
                    )

                # Busca o preço atual no Yahoo Finance.
                # Se a consulta falhar, utiliza o preço de compra
                # como referência, sem interromper a consolidação.

                try:
                    preco_yahoo = obter_preco_atual(emp.ticker)

                    if preco_yahoo is None:
                        preco_hoje = preco_compra
                    else:
                        preco_hoje = converter_decimal(
                            preco_yahoo,
                            'preco_atual'
                        )

                        if preco_hoje < 0:
                            preco_hoje = preco_compra

                except Exception:
                    app.logger.exception(
                        "Falha ao consultar cotação de %s.",
                        emp.ticker
                    )
                    preco_hoje = preco_compra

                qtd_total_acoes += qtd
                custo_total_acoes += qtd * preco_compra
                valor_atual_acoes += qtd * preco_hoje

            # ======================================================
            # 7. CONSOLIDANDO OS INVESTIMENTOS EM RENDA FIXA
            # ======================================================

            rendas = db_session.query(
                Renda_fixa
            ).filter_by(
                fk_id_investimento=fk_id_investimento
            ).all()

            custo_total_rf = Decimal("0")
            valor_atual_rf = Decimal("0")

            for rf in rendas:

                valor_investido = converter_decimal(
                    rf.valor_investido,
                    'valor_investido'
                )

                valor_final = converter_decimal(
                    rf.valor_final,
                    'valor_final'
                )

                if valor_investido < 0 or valor_final < 0:
                    raise ValueError(
                        "Os valores de renda fixa não podem ser negativos."
                    )

                custo_total_rf += valor_investido
                valor_atual_rf += valor_final

            # ======================================================
            # 8. CALCULANDO O RESULTADO CONSOLIDADO
            # ======================================================

            total_investido = (
                custo_total_acoes + custo_total_rf
            )

            valor_total_calc = (
                valor_atual_acoes + valor_atual_rf
            ).quantize(Decimal("0.01"))

            lucro_total_calc = (
                valor_total_calc - total_investido
            ).quantize(Decimal("0.01"))

            rentabilidade_calc = (
                (lucro_total_calc / total_investido) * Decimal("100")
                if total_investido > 0
                else Decimal("0")
            ).quantize(Decimal("0.01"))

            qtd_total_acoes = qtd_total_acoes.quantize(
                Decimal("0.01")
            )

            # ======================================================
            # 9. REGISTRANDO O HISTÓRICO
            # ======================================================

            novo_hist_carteira = Historico_carteira(
                fk_id_investimento=fk_id_investimento,
                valor_total=valor_total_calc,
                total_acoes=qtd_total_acoes,
                lucro_total=lucro_total_calc,
                rentabilidade_total=rentabilidade_calc
            )

            db_session.add(novo_hist_carteira)
            db_session.commit()

            # ======================================================
            # 10. RETORNANDO OS RESULTADOS
            # ======================================================

            return jsonify({
                "mensagem": "Histórico da carteira consolidado com sucesso!",
                "id_historico_carteira": novo_hist_carteira.id_historico_carteira,
                "fk_id_investimento": fk_id_investimento,
                "valor_total": float(novo_hist_carteira.valor_total),
                "total_acoes": float(novo_hist_carteira.total_acoes),
                "lucro_total": float(novo_hist_carteira.lucro_total),
                "rentabilidade_total": float(
                    novo_hist_carteira.rentabilidade_total
                ),
                "data_registro": (
                    novo_hist_carteira.data_registro.isoformat()
                    if novo_hist_carteira.data_registro else None
                )
            }), 201

        # ==========================================================
        # MÉTODO GET: LISTAR HISTÓRICOS DE CARTEIRAS
        # ==========================================================

        # 11. PAGINAÇÃO

        page = request.args.get('page', default=1, type=int)
        per_page = 10

        if page is None or page < 1:
            return jsonify({
                "erro": "A página deve ser maior que zero."
            }), 400

        offset = (page - 1) * per_page

        # 12. CONSULTA DOS HISTÓRICOS

        query = db_session.query(
            Historico_carteira
        ).join(
            Investimento,
            Historico_carteira.fk_id_investimento ==
            Investimento.id_investimento
        )

        # Usuários comuns consultam somente suas carteiras.
        if not eh_admin:
            query = query.filter(
                Investimento.fk_id_usuario == usuario.id_usuario
            )

        # 13. FILTRO OPCIONAL POR INVESTIMENTO

        fk_id_investimento = request.args.get(
            'fk_id_investimento',
            type=int
        )

        if request.args.get('fk_id_investimento') is not None:

            if fk_id_investimento is None or fk_id_investimento <= 0:
                return jsonify({
                    "erro": "ID de investimento inválido."
                }), 400

            query = query.filter(
                Historico_carteira.fk_id_investimento ==
                fk_id_investimento
            )

        # 14. CONTAGEM E ORDENAÇÃO

        total = query.count()

        total_pages = (
            (total + per_page - 1) // per_page
        )

        resultados = query.order_by(
            Historico_carteira.data_registro.desc(),
            Historico_carteira.id_historico_carteira.desc()
        ).offset(
            offset
        ).limit(
            per_page
        ).all()

        # 15. ORGANIZAÇÃO DOS RESULTADOS

        lista = []

        for hc in resultados:

            lista.append({
                "id_historico_carteira": hc.id_historico_carteira,
                "fk_id_investimento": hc.fk_id_investimento,
                "valor_total": float(hc.valor_total),
                "total_acoes": float(hc.total_acoes),
                "lucro_total": float(hc.lucro_total),
                "rentabilidade_total": float(
                    hc.rentabilidade_total
                ),
                "data_registro": (
                    hc.data_registro.isoformat()
                    if hc.data_registro else None
                )
            })

        return jsonify({
            "historicos_carteiras": lista,
            "current_page": page,
            "per_page": per_page,
            "total_pages": total_pages,
            "total_registros": total
        }), 200

    except ValueError as e:

        db_session.rollback()

        return jsonify({
            "erro": str(e)
        }), 400

    except Exception:

        db_session.rollback()

        app.logger.exception(
            "Erro ao gerenciar históricos de carteiras."
        )

        return jsonify({
            "erro": "Erro interno ao processar históricos de carteiras."
        }), 500



@app.route('/historicos_carteiras/<int:id_hc>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_historico_carteira(id_hc):

    try:
        # ==========================================================
        # 1. IDENTIFICAÇÃO E AUTORIZAÇÃO
        # ==========================================================

        usuario_id = get_jwt_identity()

        usuario = db_session.query(Usuario).filter(
            Usuario.id_usuario == int(usuario_id)
        ).first()

        if not usuario:
            return jsonify({
                "erro": "Usuário não encontrado."
            }), 404

        eh_admin = usuario.perfil == "admin"

        # ==========================================================
        # 2. LOCALIZANDO O HISTÓRICO
        # ==========================================================

        hc = db_session.query(
            Historico_carteira
        ).filter_by(
            id_historico_carteira=id_hc
        ).first()

        if not hc:
            return jsonify({
                "erro": "Histórico de carteira não encontrado."
            }), 404

        # ==========================================================
        # 3. VERIFICANDO A PROPRIEDADE DA CARTEIRA
        # ==========================================================

        investimento = db_session.query(Investimento).filter(
            Investimento.id_investimento == hc.fk_id_investimento
        ).first()

        if not investimento:
            return jsonify({
                "erro": "Investimento vinculado ao histórico não encontrado."
            }), 404

        if not eh_admin and investimento.fk_id_usuario != usuario.id_usuario:
            return jsonify({
                "erro": "Acesso negado. Este histórico não pertence ao usuário."
            }), 403

        # ==========================================================
        # MÉTODO PUT: ATUALIZAR HISTÓRICO
        # ==========================================================

        if request.method == 'PUT':

            # 4. RECEBENDO OS DADOS

            dados = request.get_json(silent=True)

            if not isinstance(dados, dict) or not dados:
                return jsonify({
                    "erro": "Informe os dados em um JSON válido."
                }), 400

            # 5. CAMPOS PERMITIDOS

            campos_permitidos = [
                'valor_total',
                'total_acoes',
                'lucro_total',
                'rentabilidade_total'
            ]

            campos_recebidos = [
                campo for campo in dados
                if campo in campos_permitidos
            ]

            if not campos_recebidos:
                return jsonify({
                    "erro": "Nenhum campo válido foi informado para atualização."
                }), 400

            # 6. VALIDANDO OS VALORES

            valores_convertidos = {}

            for campo in campos_recebidos:

                valor = dados[campo]

                if valor is None:
                    return jsonify({
                        "erro": f"O campo '{campo}' não pode ser nulo."
                    }), 400

                try:
                    numero = Decimal(str(valor))

                    if not numero.is_finite():
                        raise ValueError

                    # Valores monetários e quantidade de ações
                    # não podem ser negativos.
                    if campo in ['valor_total', 'total_acoes'] and numero < 0:
                        return jsonify({
                            "erro": f"O campo '{campo}' não pode ser negativo."
                        }), 400

                    valores_convertidos[campo] = numero.quantize(
                        Decimal("0.01")
                    )

                except (InvalidOperation, ValueError, TypeError):
                    return jsonify({
                        "erro": f"O campo '{campo}' deve possuir um valor numérico válido."
                    }), 400

            # 7. APLICANDO AS ALTERAÇÕES

            for campo, valor in valores_convertidos.items():
                setattr(hc, campo, valor)

            # 8. SALVANDO NO BANCO

            db_session.commit()

            return jsonify({
                "mensagem": "Histórico de carteira atualizado com sucesso!",
                "id_historico_carteira": hc.id_historico_carteira,
                "fk_id_investimento": hc.fk_id_investimento,
                "valor_total": float(hc.valor_total),
                "total_acoes": float(hc.total_acoes),
                "lucro_total": float(hc.lucro_total),
                "rentabilidade_total": float(hc.rentabilidade_total),
                "data_registro": (
                    hc.data_registro.isoformat()
                    if hc.data_registro else None
                )
            }), 200

        # ==========================================================
        # MÉTODO DELETE: EXCLUIR HISTÓRICO
        # ==========================================================

        elif request.method == 'DELETE':

            db_session.delete(hc)
            db_session.commit()

            return jsonify({
                "mensagem": "Histórico de carteira deletado com sucesso!",
                "id_historico_carteira": id_hc
            }), 200

    except ValueError as e:

        db_session.rollback()

        return jsonify({
            "erro": str(e)
        }), 400

    except Exception:

        db_session.rollback()

        app.logger.exception(
            "Erro ao gerenciar histórico de carteira."
        )

        return jsonify({
            "erro": "Erro interno ao gerenciar histórico de carteira."
        }), 500

@app.route('/simulacoes', methods=['GET', 'POST'])
@jwt_required()
def api_simulacoes():
    try:
        # 1. IDENTIFICAR O USUÁRIO PELO TOKEN JWT
        usuario_logado_id = get_jwt_identity()

        usuario_logado = db_session.query(Usuario).filter_by(
            id_usuario=usuario_logado_id
        ).first()

        if not usuario_logado:
            return jsonify({"erro": "Usuário não encontrado."}), 404

        # 2. POST: CRIAR SIMULAÇÃO
        if request.method == 'POST':
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict):
                return jsonify({"erro": "Envie um JSON válido."}), 400

            nome_simulacao = (dados.get('nome_simulacao') or '').strip()
            descricao = dados.get('descricao')

            if not nome_simulacao:
                return jsonify({
                    "erro": "O campo 'nome_simulacao' é obrigatório."
                }), 400

            if descricao is not None and not isinstance(descricao, str):
                return jsonify({
                    "erro": "O campo 'descricao' deve ser um texto."
                }), 400

            # O usuário da simulação é sempre o usuário autenticado.
            # Não confiamos no fk_id_usuario enviado pelo cliente.
            nova_simulacao = Simulacao(
                fk_id_usuario=usuario_logado.id_usuario,
                nome_simulacao=nome_simulacao,
                descricao=descricao
            )

            db_session.add(nova_simulacao)
            db_session.commit()

            return jsonify({
                "mensagem": "Simulação criada com sucesso!",
                "id_simulacao": nova_simulacao.id_simulacao,
                "fk_id_usuario": nova_simulacao.fk_id_usuario,
                "nome_simulacao": nova_simulacao.nome_simulacao,
                "descricao": nova_simulacao.descricao,
                "data_criacao": (
                    nova_simulacao.data_criacao.isoformat()
                    if nova_simulacao.data_criacao else None
                )
            }), 201

        # 3. GET: LISTAR SIMULAÇÕES
        page = request.args.get('page', 1, type=int)
        per_page = 10

        if page < 1:
            return jsonify({
                "erro": "A página deve ser maior que zero."
            }), 400

        query = db_session.query(Simulacao)

        # Administrador pode consultar todas as simulações.
        if usuario_logado.perfil == "admin":

            # O administrador pode filtrar por usuário.
            fk_id_usuario = request.args.get('fk_id_usuario', type=int)

            if fk_id_usuario is not None:
                if fk_id_usuario <= 0:
                    return jsonify({
                        "erro": "ID de usuário inválido."
                    }), 400

                query = query.filter(
                    Simulacao.fk_id_usuario == fk_id_usuario
                )

        else:
            # Usuário comum consulta somente as próprias simulações.
            query = query.filter(
                Simulacao.fk_id_usuario == usuario_logado.id_usuario
            )

        # 4. PAGINAÇÃO E ORDENAÇÃO
        total = query.count()

        resultados = (
            query
            .order_by(
                Simulacao.data_criacao.desc(),
                Simulacao.id_simulacao.desc()
            )
            .offset((page - 1) * per_page)
            .limit(per_page)
            .all()
        )

        lista = [{
            "id_simulacao": s.id_simulacao,
            "fk_id_usuario": s.fk_id_usuario,
            "nome_simulacao": s.nome_simulacao,
            "descricao": s.descricao,
            "data_criacao": (
                s.data_criacao.isoformat()
                if s.data_criacao else None
            )
        } for s in resultados]

        return jsonify({
            "simulacoes": lista,
            "current_page": page,
            "total_pages": (total + per_page - 1) // per_page,
            "total_registros": total
        }), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao processar simulações.")
        return jsonify({
            "erro": "Ocorreu um erro ao processar as simulações."
        }), 500


@app.route('/simulacoes/<int:id_simulacao>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_simulacao(id_simulacao):
    try:
        # 1. IDENTIFICAR O USUÁRIO AUTENTICADO
        usuario_logado_id = get_jwt_identity()

        usuario_logado = db_session.query(Usuario).filter_by(
            id_usuario=usuario_logado_id
        ).first()

        if not usuario_logado:
            return jsonify({"erro": "Usuário não encontrado."}), 404

        # 2. BUSCAR A SIMULAÇÃO
        simulacao = db_session.query(Simulacao).filter_by(
            id_simulacao=id_simulacao
        ).first()

        if not simulacao:
            return jsonify({"erro": "Simulação não encontrada."}), 404

        # 3. VERIFICAR A PROPRIEDADE
        if (
            usuario_logado.perfil != "admin"
            and simulacao.fk_id_usuario != usuario_logado.id_usuario
        ):
            return jsonify({
                "erro": "Acesso negado. Você só pode gerenciar suas próprias simulações."
            }), 403

        # 4. PUT: ATUALIZAR SIMULAÇÃO
        if request.method == 'PUT':
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict) or not dados:
                return jsonify({
                    "erro": "Envie um JSON válido com os dados para atualização."
                }), 400

            # Atualizar nome da simulação
            if 'nome_simulacao' in dados:
                nome = dados['nome_simulacao']

                if not isinstance(nome, str) or not nome.strip():
                    return jsonify({
                        "erro": "O nome da simulação não pode ser vazio."
                    }), 400

                simulacao.nome_simulacao = nome.strip()

            # Atualizar descrição
            if 'descricao' in dados:
                descricao = dados['descricao']

                if descricao is not None and not isinstance(descricao, str):
                    return jsonify({
                        "erro": "A descrição deve ser um texto."
                    }), 400

                simulacao.descricao = descricao

            db_session.commit()

            return jsonify({
                "mensagem": "Simulação atualizada com sucesso!",
                "id_simulacao": simulacao.id_simulacao,
                "fk_id_usuario": simulacao.fk_id_usuario,
                "nome_simulacao": simulacao.nome_simulacao,
                "descricao": simulacao.descricao,
                "data_criacao": (
                    simulacao.data_criacao.isoformat()
                    if simulacao.data_criacao else None
                )
            }), 200

        # 5. DELETE: EXCLUIR SIMULAÇÃO
        elif request.method == 'DELETE':

            db_session.delete(simulacao)
            db_session.commit()

            return jsonify({
                "mensagem": "Simulação deletada com sucesso!"
            }), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao gerenciar simulação.")

        return jsonify({
            "erro": "Ocorreu um erro ao gerenciar a simulação."
        }), 500




@app.route('/itens_simulacoes', methods=['GET', 'POST'])
@jwt_required()
def api_itens_simulacoes():
    from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

    try:
        # 1. IDENTIFICAR O USUÁRIO AUTENTICADO
        usuario_logado_id = get_jwt_identity()

        usuario_logado = db_session.query(Usuario).filter_by(
            id_usuario=usuario_logado_id
        ).first()

        if not usuario_logado:
            return jsonify({"erro": "Usuário não encontrado."}), 404

        # 2. FUNÇÃO PARA VALIDAR VALORES NUMÉRICOS
        def converter_decimal(valor, campo, casas=2, minimo=0):
            try:
                numero = Decimal(str(valor))
            except (InvalidOperation, ValueError, TypeError):
                raise ValueError(
                    f"O campo '{campo}' deve conter um valor numérico válido."
                )

            if not numero.is_finite():
                raise ValueError(
                    f"O campo '{campo}' possui um valor inválido."
                )

            if numero < Decimal(str(minimo)):
                raise ValueError(
                    f"O campo '{campo}' não pode ser menor que {minimo}."
                )

            formato = Decimal("1").scaleb(-casas)

            return numero.quantize(
                formato,
                rounding=ROUND_HALF_UP
            )

        # =====================================================
        # POST: ADICIONAR ITEM À SIMULAÇÃO
        # =====================================================
        if request.method == 'POST':

            dados = request.get_json(silent=True)

            if not isinstance(dados, dict):
                return jsonify({"erro": "Envie um JSON válido."}), 400

            fk_id_simulacao = dados.get('fk_id_simulacao')
            tipo_ativo = dados.get('tipo_ativo')
            valor_investido = dados.get('valor_investido')

            if not fk_id_simulacao or not tipo_ativo or valor_investido is None:
                return jsonify({
                    "erro": "Campos obrigatórios: 'fk_id_simulacao', 'tipo_ativo' e 'valor_investido'."
                }), 400

            if not isinstance(tipo_ativo, str) or not tipo_ativo.strip():
                return jsonify({
                    "erro": "O campo 'tipo_ativo' deve ser um texto válido."
                }), 400

            # 3. VALIDAR A SIMULAÇÃO
            simulacao = db_session.query(Simulacao).filter_by(
                id_simulacao=fk_id_simulacao
            ).first()

            if not simulacao:
                return jsonify({
                    "erro": "Simulação não encontrada."
                }), 404

            # Usuário comum só pode adicionar itens às próprias simulações.
            if (
                usuario_logado.perfil != "admin"
                and simulacao.fk_id_usuario != usuario_logado.id_usuario
            ):
                return jsonify({
                    "erro": "Acesso negado. Você só pode adicionar itens às suas próprias simulações."
                }), 403

            # 4. VALIDAR VALOR INVESTIDO
            v_inv = converter_decimal(
                valor_investido,
                "valor_investido",
                casas=2,
                minimo="0.01"
            )

            # 5. IDENTIFICAR EMPRESA OPCIONAL
            fk_id_empresa = dados.get('fk_id_empresa')
            ticker = (dados.get('ticker') or '').strip().upper()

            if ticker.endswith('.SA'):
                ticker = ticker[:-3]

            empresa = None

            if fk_id_empresa is not None:
                empresa = db_session.query(Empresa).filter_by(
                    id_empresa=fk_id_empresa
                ).first()

                if not empresa:
                    return jsonify({
                        "erro": "Empresa não encontrada."
                    }), 404

            elif ticker:
                empresa = db_session.query(Empresa).filter_by(
                    ticker=ticker
                ).first()

                if not empresa:
                    return jsonify({
                        "erro": f"Empresa com ticker '{ticker}' não encontrada."
                    }), 404

            if empresa:
                fk_id_empresa = empresa.id_empresa

            # 6. VALIDAR PREÇO UNITÁRIO E QUANTIDADE
            preco_unitario = dados.get('preco_unitario')
            quantidade = dados.get('quantidade')

            if empresa and preco_unitario is None:
                try:
                    preco_yahoo = obter_preco_atual(empresa.ticker)

                    if preco_yahoo is not None:
                        preco_unitario = preco_yahoo

                except Exception:
                    app.logger.exception(
                        "Erro ao buscar preço da empresa no Yahoo Finance."
                    )

            if preco_unitario is not None:
                preco_unitario = converter_decimal(
                    preco_unitario,
                    "preco_unitario",
                    casas=4,
                    minimo="0.0001"
                )

            if quantidade is not None:
                quantidade = converter_decimal(
                    quantidade,
                    "quantidade",
                    casas=4,
                    minimo="0.0001"
                )

            # Calcula a quantidade caso ela não tenha sido informada.
            if quantidade is None and preco_unitario is not None:
                quantidade = (
                    v_inv / preco_unitario
                ).quantize(
                    Decimal("0.0001"),
                    rounding=ROUND_HALF_UP
                )

            # Não permite cadastrar ação sem quantidade calculável.
            if empresa and quantidade is None:
                return jsonify({
                    "erro": "Não foi possível obter o preço da ação. Informe o preço unitário ou tente novamente."
                }), 400

            # 7. VALIDAR TAXA E PRAZO
            taxa = dados.get('taxa')
            prazo = dados.get('prazo')

            if (taxa is None) != (prazo is None):
                return jsonify({
                    "erro": "Informe a taxa e o prazo juntos para calcular a projeção."
                }), 400

            if taxa is not None:
                taxa = converter_decimal(
                    taxa,
                    "taxa",
                    casas=4,
                    minimo=0
                )

                if isinstance(prazo, bool):
                    return jsonify({
                        "erro": "O prazo deve ser um número inteiro positivo."
                    }), 400

                try:
                    prazo = int(prazo)
                except (ValueError, TypeError):
                    return jsonify({
                        "erro": "O prazo deve ser um número inteiro positivo."
                    }), 400

                if prazo <= 0 or str(prazo) != str(dados.get('prazo')).strip():
                    return jsonify({
                        "erro": "O prazo deve ser um número inteiro positivo."
                    }), 400

            # 8. CALCULAR VALOR FINAL ESTIMADO
            if dados.get('valor_final_estimado') is not None:

                valor_final_est = converter_decimal(
                    dados['valor_final_estimado'],
                    "valor_final_estimado",
                    casas=2,
                    minimo=0
                )

            elif taxa is not None and prazo is not None:

                anos = prazo / 12.0

                calc = calcular_rendimento_renda_fixa(
                    float(v_inv),
                    float(taxa),
                    anos
                )

                valor_final_est = converter_decimal(
                    calc['valor_final'],
                    "valor_final_estimado",
                    casas=2,
                    minimo=0
                )

            else:
                valor_final_est = v_inv

            # A rentabilidade é calculada pelo servidor.
            rentabilidade_est = (
                (valor_final_est - v_inv) / v_inv
            ) * Decimal("100")

            rentabilidade_est = rentabilidade_est.quantize(
                Decimal("0.01"),
                rounding=ROUND_HALF_UP
            )

            # 9. CRIAR ITEM DA SIMULAÇÃO
            novo_item = Item_simulacao(
                fk_id_simulacao=simulacao.id_simulacao,
                fk_id_empresa=fk_id_empresa,
                tipo_ativo=tipo_ativo.strip(),
                valor_investido=v_inv,
                quantidade=quantidade,
                preco_unitario=preco_unitario,
                taxa=taxa,
                prazo=prazo,
                valor_final_estimado=valor_final_est,
                rentabilidade_estimada=rentabilidade_est
            )

            db_session.add(novo_item)
            db_session.commit()

            return jsonify({
                "mensagem": "Item adicionado à simulação com sucesso!",
                "id_item_simulacao": novo_item.id_item_simulacao,
                "fk_id_simulacao": novo_item.fk_id_simulacao,
                "fk_id_empresa": novo_item.fk_id_empresa,
                "tipo_ativo": novo_item.tipo_ativo,
                "valor_investido": float(novo_item.valor_investido),
                "quantidade": (
                    float(novo_item.quantidade)
                    if novo_item.quantidade is not None else None
                ),
                "preco_unitario": (
                    float(novo_item.preco_unitario)
                    if novo_item.preco_unitario is not None else None
                ),
                "taxa": (
                    float(novo_item.taxa)
                    if novo_item.taxa is not None else None
                ),
                "prazo": novo_item.prazo,
                "valor_final_estimado": float(novo_item.valor_final_estimado),
                "rentabilidade_estimada": float(novo_item.rentabilidade_estimada)
            }), 201

        # =====================================================
        # GET: LISTAR ITENS DAS SIMULAÇÕES
        # =====================================================

        fk_id_simulacao = request.args.get(
            'fk_id_simulacao',
            type=int
        )

        query = (
            db_session.query(Item_simulacao)
            .join(
                Simulacao,
                Item_simulacao.fk_id_simulacao == Simulacao.id_simulacao
            )
        )

        # Administrador pode consultar todos os itens.
        if usuario_logado.perfil == "admin":

            if fk_id_simulacao is not None:

                if fk_id_simulacao <= 0:
                    return jsonify({
                        "erro": "ID de simulação inválido."
                    }), 400

                query = query.filter(
                    Item_simulacao.fk_id_simulacao == fk_id_simulacao
                )

        else:
            # Usuário comum só consulta os itens das próprias simulações.
            query = query.filter(
                Simulacao.fk_id_usuario == usuario_logado.id_usuario
            )

            if fk_id_simulacao is not None:
                query = query.filter(
                    Item_simulacao.fk_id_simulacao == fk_id_simulacao
                )

        resultados = (
            query
            .order_by(Item_simulacao.id_item_simulacao.desc())
            .all()
        )

        lista = [{
            "id_item_simulacao": item.id_item_simulacao,
            "fk_id_simulacao": item.fk_id_simulacao,
            "fk_id_empresa": item.fk_id_empresa,
            "tipo_ativo": item.tipo_ativo,
            "valor_investido": float(item.valor_investido),
            "quantidade": (
                float(item.quantidade)
                if item.quantidade is not None else None
            ),
            "preco_unitario": (
                float(item.preco_unitario)
                if item.preco_unitario is not None else None
            ),
            "taxa": (
                float(item.taxa)
                if item.taxa is not None else None
            ),
            "prazo": item.prazo,
            "valor_final_estimado": float(item.valor_final_estimado),
            "rentabilidade_estimada": float(item.rentabilidade_estimada)
        } for item in resultados]

        return jsonify({
            "itens_simulacoes": lista,
            "total": len(lista)
        }), 200

    except ValueError as e:
        db_session.rollback()
        return jsonify({"erro": str(e)}), 400

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao processar itens das simulações.")

        return jsonify({
            "erro": "Ocorreu um erro ao processar os itens da simulação."
        }), 500

@app.route('/itens_simulacoes/<int:id_item>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_item_simulacao(id_item):
    from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

    try:
        # 1. IDENTIFICAR USUÁRIO AUTENTICADO
        usuario_logado_id = get_jwt_identity()

        usuario_logado = db_session.query(Usuario).filter_by(
            id_usuario=usuario_logado_id
        ).first()

        if not usuario_logado:
            return jsonify({"erro": "Usuário não encontrado."}), 404

        # 2. BUSCAR ITEM
        item = db_session.query(Item_simulacao).filter_by(
            id_item_simulacao=id_item
        ).first()

        if not item:
            return jsonify({
                "erro": "Item de simulação não encontrado."
            }), 404

        # 3. BUSCAR SIMULAÇÃO VINCULADA
        simulacao = db_session.query(Simulacao).filter_by(
            id_simulacao=item.fk_id_simulacao
        ).first()

        if not simulacao:
            return jsonify({
                "erro": "Simulação vinculada não encontrada."
            }), 404

        # 4. VERIFICAR PERMISSÃO
        if (
            usuario_logado.perfil != "admin"
            and simulacao.fk_id_usuario != usuario_logado.id_usuario
        ):
            return jsonify({
                "erro": "Acesso negado. Você só pode gerenciar itens das suas próprias simulações."
            }), 403

        # 5. FUNÇÃO DE VALIDAÇÃO NUMÉRICA
        def converter_decimal(valor, campo, casas=2, minimo=0):
            try:
                numero = Decimal(str(valor))
            except (InvalidOperation, ValueError, TypeError):
                raise ValueError(
                    f"O campo '{campo}' deve conter um valor numérico válido."
                )

            if not numero.is_finite():
                raise ValueError(
                    f"O campo '{campo}' possui um valor inválido."
                )

            if numero < Decimal(str(minimo)):
                raise ValueError(
                    f"O campo '{campo}' não pode ser menor que {minimo}."
                )

            formato = Decimal("1").scaleb(-casas)

            return numero.quantize(
                formato,
                rounding=ROUND_HALF_UP
            )

        # =====================================================
        # PUT: ATUALIZAR ITEM
        # =====================================================
        if request.method == 'PUT':

            dados = request.get_json(silent=True)

            if not isinstance(dados, dict) or not dados:
                return jsonify({
                    "erro": "Envie um JSON válido com os dados para atualização."
                }), 400

            # 6. ATUALIZAR TIPO DO ATIVO
            if 'tipo_ativo' in dados:
                tipo_ativo = dados['tipo_ativo']

                if not isinstance(tipo_ativo, str) or not tipo_ativo.strip():
                    return jsonify({
                        "erro": "O tipo do ativo deve ser um texto válido."
                    }), 400

                item.tipo_ativo = tipo_ativo.strip()

            # 7. ATUALIZAR EMPRESA
            if 'fk_id_empresa' in dados:
                fk_id_empresa = dados['fk_id_empresa']

                if fk_id_empresa is None:
                    item.fk_id_empresa = None

                else:
                    empresa = db_session.query(Empresa).filter_by(
                        id_empresa=fk_id_empresa
                    ).first()

                    if not empresa:
                        return jsonify({
                            "erro": "Empresa não encontrada."
                        }), 404

                    item.fk_id_empresa = empresa.id_empresa

            # 8. ATUALIZAR VALOR INVESTIDO
            if 'valor_investido' in dados:
                item.valor_investido = converter_decimal(
                    dados['valor_investido'],
                    "valor_investido",
                    casas=2,
                    minimo="0.01"
                )

            # 9. ATUALIZAR QUANTIDADE
            if 'quantidade' in dados:
                if dados['quantidade'] is None:
                    item.quantidade = None
                else:
                    item.quantidade = converter_decimal(
                        dados['quantidade'],
                        "quantidade",
                        casas=4,
                        minimo="0.0001"
                    )

            # 10. ATUALIZAR PREÇO UNITÁRIO
            if 'preco_unitario' in dados:
                if dados['preco_unitario'] is None:
                    item.preco_unitario = None
                else:
                    item.preco_unitario = converter_decimal(
                        dados['preco_unitario'],
                        "preco_unitario",
                        casas=4,
                        minimo="0.0001"
                    )

            # 11. ATUALIZAR TAXA
            if 'taxa' in dados:
                if dados['taxa'] is None:
                    item.taxa = None
                else:
                    item.taxa = converter_decimal(
                        dados['taxa'],
                        "taxa",
                        casas=4,
                        minimo=0
                    )

            # 12. ATUALIZAR PRAZO
            if 'prazo' in dados:
                prazo = dados['prazo']

                if prazo is None:
                    item.prazo = None
                else:
                    if isinstance(prazo, bool):
                        return jsonify({
                            "erro": "O prazo deve ser um número inteiro positivo."
                        }), 400

                    try:
                        prazo_convertido = int(prazo)
                    except (ValueError, TypeError):
                        return jsonify({
                            "erro": "O prazo deve ser um número inteiro positivo."
                        }), 400

                    if prazo_convertido <= 0 or str(prazo_convertido) != str(prazo).strip():
                        return jsonify({
                            "erro": "O prazo deve ser um número inteiro positivo."
                        }), 400

                    item.prazo = prazo_convertido

            # 13. VALIDAR VALOR INVESTIDO FINAL
            valor_investido = converter_decimal(
                item.valor_investido,
                "valor_investido",
                casas=2,
                minimo="0.01"
            )

            # 14. RECALCULAR PROJEÇÃO
            if item.taxa is not None and item.prazo is not None:

                anos = float(item.prazo) / 12.0

                calc = calcular_rendimento_renda_fixa(
                    float(valor_investido),
                    float(item.taxa),
                    anos
                )

                item.valor_final_estimado = converter_decimal(
                    calc['valor_final'],
                    "valor_final_estimado",
                    casas=2,
                    minimo=0
                )

            elif 'valor_investido' in dados:
                # Se não houver taxa e prazo, o valor final acompanha
                # o valor investido, pois não existe projeção calculável.
                item.valor_final_estimado = valor_investido

            # 15. RECALCULAR RENTABILIDADE
            valor_final = converter_decimal(
                item.valor_final_estimado,
                "valor_final_estimado",
                casas=2,
                minimo=0
            )

            item.rentabilidade_estimada = (
                (valor_final - valor_investido) / valor_investido
            ) * Decimal("100")

            item.rentabilidade_estimada = item.rentabilidade_estimada.quantize(
                Decimal("0.01"),
                rounding=ROUND_HALF_UP
            )

            db_session.commit()

            return jsonify({
                "mensagem": "Item de simulação atualizado com sucesso!",
                "id_item_simulacao": item.id_item_simulacao,
                "fk_id_simulacao": item.fk_id_simulacao,
                "fk_id_empresa": item.fk_id_empresa,
                "tipo_ativo": item.tipo_ativo,
                "valor_investido": float(item.valor_investido),
                "quantidade": (
                    float(item.quantidade)
                    if item.quantidade is not None else None
                ),
                "preco_unitario": (
                    float(item.preco_unitario)
                    if item.preco_unitario is not None else None
                ),
                "taxa": (
                    float(item.taxa)
                    if item.taxa is not None else None
                ),
                "prazo": item.prazo,
                "valor_final_estimado": float(item.valor_final_estimado),
                "rentabilidade_estimada": float(item.rentabilidade_estimada)
            }), 200

        # =====================================================
        # DELETE: EXCLUIR ITEM
        # =====================================================
        elif request.method == 'DELETE':

            db_session.delete(item)
            db_session.commit()

            return jsonify({
                "mensagem": "Item de simulação deletado com sucesso!"
            }), 200

    except ValueError as e:
        db_session.rollback()
        return jsonify({"erro": str(e)}), 400

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao gerenciar item de simulação.")

        return jsonify({
            "erro": "Ocorreu um erro ao gerenciar o item da simulação."
        }), 500

@app.route('/categorias_financeiras', methods=['GET', 'POST'])
@jwt_required()
def api_categorias_financeiras():
    try:
        # 1. IDENTIFICAR USUÁRIO AUTENTICADO
        usuario_logado_id = get_jwt_identity()

        usuario_logado = db_session.query(Usuario).filter_by(
            id_usuario=usuario_logado_id
        ).first()

        if not usuario_logado:
            return jsonify({"erro": "Usuário não encontrado."}), 404

        # POST: CRIAR CATEGORIA FINANCEIRA
        if request.method == 'POST':
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict):
                return jsonify({"erro": "Envie um JSON válido."}), 400

            nome = dados.get('nome')
            tipo = dados.get('tipo')
            descricao = dados.get('descricao')

            if not isinstance(nome, str) or not nome.strip():
                return jsonify({
                    "erro": "O campo 'nome' é obrigatório e deve ser um texto."
                }), 400

            if not isinstance(tipo, str) or not tipo.strip():
                return jsonify({
                    "erro": "O campo 'tipo' é obrigatório."
                }), 400

            tipo = tipo.strip().upper()

            if tipo not in ['RECEITA', 'DESPESA']:
                return jsonify({
                    "erro": "O tipo deve ser RECEITA ou DESPESA."
                }), 400

            if descricao is not None and not isinstance(descricao, str):
                return jsonify({
                    "erro": "O campo 'descricao' deve ser um texto."
                }), 400

            # A categoria pertence sempre ao usuário autenticado.
            nova_categoria = Categoria_financeira(
                fk_id_usuario=usuario_logado.id_usuario,
                nome=nome.strip(),
                tipo=tipo,
                descricao=descricao.strip() if descricao else None
            )

            db_session.add(nova_categoria)
            db_session.commit()

            return jsonify({
                "mensagem": "Categoria financeira criada com sucesso!",
                "id_categoria": nova_categoria.id_categoria,
                "fk_id_usuario": nova_categoria.fk_id_usuario,
                "nome": nova_categoria.nome,
                "tipo": nova_categoria.tipo,
                "descricao": nova_categoria.descricao
            }), 201

        # GET: LISTAR CATEGORIAS FINANCEIRAS
        fk_id_usuario = request.args.get('fk_id_usuario', type=int)
        tipo = request.args.get('tipo', '').strip().upper()

        if tipo and tipo not in ['RECEITA', 'DESPESA']:
            return jsonify({
                "erro": "O filtro tipo deve ser RECEITA ou DESPESA."
            }), 400

        query = db_session.query(Categoria_financeira)

        # Administrador pode consultar categorias de qualquer usuário.
        if usuario_logado.perfil == "admin":

            if fk_id_usuario is not None:
                if fk_id_usuario <= 0:
                    return jsonify({
                        "erro": "ID de usuário inválido."
                    }), 400

                query = query.filter(
                    Categoria_financeira.fk_id_usuario == fk_id_usuario
                )

        else:
            # Usuário comum consulta somente suas categorias.
            query = query.filter(
                Categoria_financeira.fk_id_usuario == usuario_logado.id_usuario
            )

        if tipo:
            query = query.filter(
                Categoria_financeira.tipo == tipo
            )

        resultados = query.order_by(
            Categoria_financeira.nome.asc()
        ).all()

        lista = [{
            "id_categoria": c.id_categoria,
            "fk_id_usuario": c.fk_id_usuario,
            "nome": c.nome,
            "tipo": c.tipo,
            "descricao": c.descricao
        } for c in resultados]

        return jsonify({
            "categorias": lista,
            "total": len(lista)
        }), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao processar categorias financeiras.")

        return jsonify({
            "erro": "Ocorreu um erro ao processar as categorias financeiras."
        }), 500

@app.route('/categorias_financeiras/<int:id_categoria>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_categoria_financeira(id_categoria):
    try:
        # 1. IDENTIFICAR USUÁRIO AUTENTICADO
        usuario_logado_id = get_jwt_identity()

        usuario_logado = db_session.query(Usuario).filter_by(
            id_usuario=usuario_logado_id
        ).first()

        if not usuario_logado:
            return jsonify({"erro": "Usuário não encontrado."}), 404

        # 2. BUSCAR CATEGORIA
        categoria = db_session.query(Categoria_financeira).filter_by(
            id_categoria=id_categoria
        ).first()

        if not categoria:
            return jsonify({
                "erro": "Categoria financeira não encontrada."
            }), 404

        # 3. VERIFICAR PROPRIEDADE
        if (
            usuario_logado.perfil != "admin"
            and categoria.fk_id_usuario != usuario_logado.id_usuario
        ):
            return jsonify({
                "erro": "Acesso negado. Você só pode gerenciar suas próprias categorias."
            }), 403

        # PUT: ATUALIZAR CATEGORIA
        if request.method == 'PUT':
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict) or not dados:
                return jsonify({
                    "erro": "Envie um JSON válido com os dados para atualização."
                }), 400

            # Atualizar nome
            if 'nome' in dados:
                nome = dados['nome']

                if not isinstance(nome, str) or not nome.strip():
                    return jsonify({
                        "erro": "O nome da categoria não pode ser vazio."
                    }), 400

                categoria.nome = nome.strip()

            # Atualizar tipo
            if 'tipo' in dados:
                tipo = dados['tipo']

                if not isinstance(tipo, str):
                    return jsonify({
                        "erro": "O tipo deve ser um texto válido."
                    }), 400

                tipo = tipo.strip().upper()

                if tipo not in ['RECEITA', 'DESPESA']:
                    return jsonify({
                        "erro": "O tipo deve ser RECEITA ou DESPESA."
                    }), 400

                categoria.tipo = tipo

            # Atualizar descrição
            if 'descricao' in dados:
                descricao = dados['descricao']

                if descricao is not None and not isinstance(descricao, str):
                    return jsonify({
                        "erro": "A descrição deve ser um texto."
                    }), 400

                categoria.descricao = descricao.strip() if descricao else None

            db_session.commit()

            return jsonify({
                "mensagem": "Categoria atualizada com sucesso!",
                "id_categoria": categoria.id_categoria,
                "fk_id_usuario": categoria.fk_id_usuario,
                "nome": categoria.nome,
                "tipo": categoria.tipo,
                "descricao": categoria.descricao
            }), 200

        # DELETE: EXCLUIR CATEGORIA
        elif request.method == 'DELETE':

            # Verificar movimentações vinculadas
            mov_vinculada = db_session.query(
                Movimentacao_financeira
            ).filter_by(
                fk_id_categoria=id_categoria
            ).first()

            if mov_vinculada:
                return jsonify({
                    "erro": "Não é possível deletar: existem movimentações vinculadas a esta categoria."
                }), 409

            db_session.delete(categoria)
            db_session.commit()

            return jsonify({
                "mensagem": "Categoria deletada com sucesso!"
            }), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao gerenciar categoria financeira.")

        return jsonify({
            "erro": "Ocorreu um erro ao gerenciar a categoria financeira."
        }), 500

@app.route('/movimentacoes_financeiras', methods=['GET', 'POST'])
@jwt_required()
def api_movimentacoes_financeiras():
    from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

    try:
        # 1. IDENTIFICAR USUÁRIO AUTENTICADO
        usuario_logado_id = get_jwt_identity()

        usuario_logado = db_session.query(Usuario).filter_by(
            id_usuario=usuario_logado_id
        ).first()

        if not usuario_logado:
            return jsonify({"erro": "Usuário não encontrado."}), 404

        # POST: REGISTRAR MOVIMENTAÇÃO FINANCEIRA
        if request.method == 'POST':
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict):
                return jsonify({"erro": "Envie um JSON válido."}), 400

            fk_id_categoria = dados.get('fk_id_categoria')
            valor = dados.get('valor')
            descricao = dados.get('descricao')

            if fk_id_categoria is None or valor is None:
                return jsonify({
                    "erro": "Os campos 'fk_id_categoria' e 'valor' são obrigatórios."
                }), 400

            # 2. VALIDAR VALOR
            try:
                valor_decimal = Decimal(str(valor))
            except (InvalidOperation, ValueError, TypeError):
                return jsonify({
                    "erro": "O valor deve ser numérico."
                }), 400

            if not valor_decimal.is_finite() or valor_decimal <= 0:
                return jsonify({
                    "erro": "O valor deve ser maior que zero e válido."
                }), 400

            valor_decimal = valor_decimal.quantize(
                Decimal("0.01"),
                rounding=ROUND_HALF_UP
            )

            # 3. VALIDAR DESCRIÇÃO
            if descricao is not None and not isinstance(descricao, str):
                return jsonify({
                    "erro": "A descrição deve ser um texto."
                }), 400

            # 4. BUSCAR CATEGORIA
            categoria = db_session.query(Categoria_financeira).filter_by(
                id_categoria=fk_id_categoria
            ).first()

            if not categoria:
                return jsonify({
                    "erro": "Categoria financeira não encontrada."
                }), 404

            # 5. VERIFICAR PROPRIEDADE DA CATEGORIA
            if (
                usuario_logado.perfil != "admin"
                and categoria.fk_id_usuario != usuario_logado.id_usuario
            ):
                return jsonify({
                    "erro": "Acesso negado. Essa categoria não pertence à sua conta."
                }), 403

            # 6. DEFINIR TIPO PELA CATEGORIA
            tipo = categoria.tipo.upper()

            # Não permite que o cliente altere o tipo da categoria.
            tipo_enviado = dados.get('tipo')

            if tipo_enviado is not None:
                if not isinstance(tipo_enviado, str):
                    return jsonify({
                        "erro": "O tipo deve ser um texto válido."
                    }), 400

                if tipo_enviado.strip().upper() != tipo:
                    return jsonify({
                        "erro": "O tipo da movimentação deve corresponder ao tipo da categoria."
                    }), 400

            # 7. VALIDAR DATA DA MOVIMENTAÇÃO
            data_mov = dados.get('data_movimentacao')

            if data_mov:
                if not isinstance(data_mov, str):
                    return jsonify({
                        "erro": "A data deve ser informada como texto."
                    }), 400

                try:
                    data_mov = datetime.fromisoformat(data_mov)
                except ValueError:
                    return jsonify({
                        "erro": "Data inválida. Utilize YYYY-MM-DD ou YYYY-MM-DDTHH:MM:SS."
                    }), 400
            else:
                data_mov = datetime.now()

            # 8. CRIAR MOVIMENTAÇÃO
            nova_mov = Movimentacao_financeira(
                fk_id_usuario=usuario_logado.id_usuario,
                fk_id_categoria=categoria.id_categoria,
                tipo=tipo,
                descricao=descricao.strip() if descricao else None,
                valor=valor_decimal,
                data_movimentacao=data_mov
            )

            db_session.add(nova_mov)
            db_session.commit()

            return jsonify({
                "mensagem": "Movimentação financeira registrada com sucesso!",
                "id_movimentacao": nova_mov.id_movimentacao,
                "fk_id_usuario": nova_mov.fk_id_usuario,
                "fk_id_categoria": nova_mov.fk_id_categoria,
                "categoria": categoria.nome,
                "tipo": nova_mov.tipo,
                "descricao": nova_mov.descricao,
                "valor": float(nova_mov.valor),
                "data_movimentacao": nova_mov.data_movimentacao.isoformat()
            }), 201

        # GET: LISTAR MOVIMENTAÇÕES FINANCEIRAS
        page = request.args.get('page', 1, type=int)
        per_page = 10

        fk_id_usuario = request.args.get('fk_id_usuario', type=int)
        fk_id_categoria = request.args.get('fk_id_categoria', type=int)
        tipo = request.args.get('tipo', '').strip().upper()

        if page < 1:
            return jsonify({
                "erro": "A página deve ser maior que zero."
            }), 400

        if tipo and tipo not in ['RECEITA', 'DESPESA']:
            return jsonify({
                "erro": "O tipo deve ser RECEITA ou DESPESA."
            }), 400

        query = db_session.query(
            Movimentacao_financeira,
            Categoria_financeira
        ).join(
            Categoria_financeira,
            Movimentacao_financeira.fk_id_categoria == Categoria_financeira.id_categoria
        )

        # Administrador pode consultar movimentações de qualquer usuário.
        if usuario_logado.perfil == "admin":

            if fk_id_usuario is not None:
                if fk_id_usuario <= 0:
                    return jsonify({
                        "erro": "ID de usuário inválido."
                    }), 400

                query = query.filter(
                    Movimentacao_financeira.fk_id_usuario == fk_id_usuario
                )

        else:
            # Usuário comum consulta somente suas movimentações.
            query = query.filter(
                Movimentacao_financeira.fk_id_usuario == usuario_logado.id_usuario
            )

        # 9. APLICAR FILTROS
        if fk_id_categoria is not None:
            if fk_id_categoria <= 0:
                return jsonify({
                    "erro": "ID de categoria inválido."
                }), 400

            query = query.filter(
                Movimentacao_financeira.fk_id_categoria == fk_id_categoria
            )

        if tipo:
            query = query.filter(
                Movimentacao_financeira.tipo == tipo
            )

        # 10. PAGINAÇÃO
        total = query.count()

        resultados = (
            query
            .order_by(
                Movimentacao_financeira.data_movimentacao.desc(),
                Movimentacao_financeira.id_movimentacao.desc()
            )
            .offset((page - 1) * per_page)
            .limit(per_page)
            .all()
        )

        lista = [{
            "id_movimentacao": mov.id_movimentacao,
            "fk_id_usuario": mov.fk_id_usuario,
            "fk_id_categoria": mov.fk_id_categoria,
            "nome_categoria": cat.nome,
            "tipo": mov.tipo,
            "descricao": mov.descricao,
            "valor": float(mov.valor),
            "data_movimentacao": mov.data_movimentacao.isoformat(),
            "data_registro": (
                mov.data_registro.isoformat()
                if mov.data_registro else None
            )
        } for mov, cat in resultados]

        return jsonify({
            "movimentacoes": lista,
            "current_page": page,
            "total_pages": (total + per_page - 1) // per_page,
            "total_registros": total
        }), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao processar movimentações financeiras.")

        return jsonify({
            "erro": "Ocorreu um erro ao processar as movimentações financeiras."
        }), 500

@app.route('/movimentacoes_financeiras/<int:id_mov>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_movimentacao_financeira(id_mov):
    from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

    try:
        # 1. IDENTIFICAR USUÁRIO AUTENTICADO
        usuario_logado_id = get_jwt_identity()

        usuario_logado = db_session.query(Usuario).filter_by(
            id_usuario=usuario_logado_id
        ).first()

        if not usuario_logado:
            return jsonify({"erro": "Usuário não encontrado."}), 404

        # 2. BUSCAR MOVIMENTAÇÃO
        mov = db_session.query(Movimentacao_financeira).filter_by(
            id_movimentacao=id_mov
        ).first()

        if not mov:
            return jsonify({
                "erro": "Movimentação financeira não encontrada."
            }), 404

        # 3. VERIFICAR PROPRIEDADE
        if (
            usuario_logado.perfil != "admin"
            and mov.fk_id_usuario != usuario_logado.id_usuario
        ):
            return jsonify({
                "erro": "Acesso negado. Você só pode gerenciar suas próprias movimentações."
            }), 403

        # PUT: ATUALIZAR MOVIMENTAÇÃO
        if request.method == 'PUT':
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict) or not dados:
                return jsonify({
                    "erro": "Envie um JSON válido com os dados para atualização."
                }), 400

            # 4. IDENTIFICAR CATEGORIA ATUAL OU NOVA
            categoria = db_session.query(Categoria_financeira).filter_by(
                id_categoria=mov.fk_id_categoria
            ).first()

            if not categoria:
                return jsonify({
                    "erro": "A categoria atual da movimentação não foi encontrada."
                }), 404

            # 5. ATUALIZAR CATEGORIA
            if 'fk_id_categoria' in dados:
                fk_id_categoria = dados['fk_id_categoria']

                if isinstance(fk_id_categoria, bool) or fk_id_categoria is None:
                    return jsonify({
                        "erro": "Informe um ID de categoria válido."
                    }), 400

                nova_categoria = db_session.query(
                    Categoria_financeira
                ).filter_by(
                    id_categoria=fk_id_categoria
                ).first()

                if not nova_categoria:
                    return jsonify({
                        "erro": "Categoria informada não encontrada."
                    }), 404

                if (
                    usuario_logado.perfil != "admin"
                    and nova_categoria.fk_id_usuario != usuario_logado.id_usuario
                ):
                    return jsonify({
                        "erro": "Acesso negado. Essa categoria não pertence à sua conta."
                    }), 403

                categoria = nova_categoria
                mov.fk_id_categoria = categoria.id_categoria

            # 6. VALIDAR TIPO
            if 'tipo' in dados:
                tipo = dados['tipo']

                if not isinstance(tipo, str):
                    return jsonify({
                        "erro": "O tipo deve ser um texto válido."
                    }), 400

                if tipo.strip().upper() != categoria.tipo.upper():
                    return jsonify({
                        "erro": "O tipo da movimentação deve corresponder ao tipo da categoria."
                    }), 400

            # O tipo sempre acompanha a categoria.
            mov.tipo = categoria.tipo.upper()

            # 7. ATUALIZAR DESCRIÇÃO
            if 'descricao' in dados:
                descricao = dados['descricao']

                if descricao is not None and not isinstance(descricao, str):
                    return jsonify({
                        "erro": "A descrição deve ser um texto."
                    }), 400

                mov.descricao = descricao.strip() if descricao else None

            # 8. ATUALIZAR VALOR
            if 'valor' in dados:
                try:
                    valor = Decimal(str(dados['valor']))
                except (InvalidOperation, ValueError, TypeError):
                    return jsonify({
                        "erro": "O valor deve ser numérico."
                    }), 400

                if not valor.is_finite() or valor <= 0:
                    return jsonify({
                        "erro": "O valor deve ser maior que zero e válido."
                    }), 400

                mov.valor = valor.quantize(
                    Decimal("0.01"),
                    rounding=ROUND_HALF_UP
                )

            # 9. ATUALIZAR DATA
            if 'data_movimentacao' in dados:
                data_mov = dados['data_movimentacao']

                if not isinstance(data_mov, str) or not data_mov.strip():
                    return jsonify({
                        "erro": "Informe uma data válida."
                    }), 400

                try:
                    mov.data_movimentacao = datetime.fromisoformat(
                        data_mov
                    )
                except ValueError:
                    return jsonify({
                        "erro": "Data inválida. Utilize YYYY-MM-DD ou YYYY-MM-DDTHH:MM:SS."
                    }), 400

            db_session.commit()

            return jsonify({
                "mensagem": "Movimentação atualizada com sucesso!",
                "id_movimentacao": mov.id_movimentacao,
                "fk_id_usuario": mov.fk_id_usuario,
                "fk_id_categoria": mov.fk_id_categoria,
                "categoria": categoria.nome,
                "tipo": mov.tipo,
                "descricao": mov.descricao,
                "valor": float(mov.valor),
                "data_movimentacao": mov.data_movimentacao.isoformat()
            }), 200

        # DELETE: EXCLUIR MOVIMENTAÇÃO
        elif request.method == 'DELETE':

            db_session.delete(mov)
            db_session.commit()

            return jsonify({
                "mensagem": "Movimentação financeira deletada com sucesso!"
            }), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao gerenciar movimentação financeira.")

        return jsonify({
            "erro": "Ocorreu um erro ao gerenciar a movimentação financeira."
        }), 500

@app.route('/orcamentos', methods=['GET', 'POST'])
@jwt_required()
def api_orcamentos():
    from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

    try:
        # 1. IDENTIFICAR USUÁRIO AUTENTICADO
        usuario_logado_id = get_jwt_identity()

        usuario_logado = db_session.query(Usuario).filter_by(
            id_usuario=usuario_logado_id
        ).first()

        if not usuario_logado:
            return jsonify({"erro": "Usuário não encontrado."}), 404

        # POST: CRIAR ORÇAMENTO
        if request.method == 'POST':
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict):
                return jsonify({"erro": "Envie um JSON válido."}), 400

            fk_id_categoria = dados.get('fk_id_categoria')
            valor_limite = dados.get('valor_limite')

            if fk_id_categoria is None or valor_limite is None:
                return jsonify({
                    "erro": "Campos obrigatórios: 'fk_id_categoria' e 'valor_limite'."
                }), 400

            # 2. VALIDAR CATEGORIA
            if isinstance(fk_id_categoria, bool):
                return jsonify({"erro": "ID de categoria inválido."}), 400

            categoria = db_session.query(Categoria_financeira).filter_by(
                id_categoria=fk_id_categoria
            ).first()

            if not categoria:
                return jsonify({"erro": "Categoria não encontrada."}), 404

            if (
                usuario_logado.perfil != "admin"
                and categoria.fk_id_usuario != usuario_logado.id_usuario
            ):
                return jsonify({
                    "erro": "Você não pode utilizar uma categoria de outro usuário."
                }), 403

            if categoria.tipo.upper() != "DESPESA":
                return jsonify({
                    "erro": "Orçamentos devem utilizar categorias do tipo DESPESA."
                }), 400

            # 3. VALIDAR VALOR LIMITE
            try:
                valor_limite = Decimal(str(valor_limite))
            except (InvalidOperation, ValueError, TypeError):
                return jsonify({"erro": "Valor limite inválido."}), 400

            if not valor_limite.is_finite() or valor_limite <= 0:
                return jsonify({
                    "erro": "O valor limite deve ser maior que zero."
                }), 400

            valor_limite = valor_limite.quantize(
                Decimal("0.01"),
                rounding=ROUND_HALF_UP
            )

            # 4. VALIDAR MÊS E ANO
            hoje = datetime.now()

            mes_ref = dados.get('mes_referencia', hoje.month)
            ano_ref = dados.get('ano_referencia', hoje.year)

            if (
                isinstance(mes_ref, bool)
                or not isinstance(mes_ref, int)
                or mes_ref < 1
                or mes_ref > 12
            ):
                return jsonify({
                    "erro": "Mês de referência deve ser um número entre 1 e 12."
                }), 400

            if (
                isinstance(ano_ref, bool)
                or not isinstance(ano_ref, int)
                or ano_ref < 2000
                or ano_ref > 2100
            ):
                return jsonify({
                    "erro": "Ano de referência inválido."
                }), 400

            # 5. VERIFICAR ORÇAMENTO DUPLICADO
            existente = db_session.query(Orcamento).filter_by(
                fk_id_usuario=usuario_logado.id_usuario,
                fk_id_categoria=categoria.id_categoria,
                mes_referencia=mes_ref,
                ano_referencia=ano_ref
            ).first()

            if existente:
                return jsonify({
                    "erro": f"Já existe um orçamento para esta categoria em {mes_ref:02d}/{ano_ref}."
                }), 409

            # 6. CRIAR ORÇAMENTO
            novo_orcamento = Orcamento(
                fk_id_usuario=usuario_logado.id_usuario,
                fk_id_categoria=categoria.id_categoria,
                valor_limite=valor_limite,
                mes_referencia=mes_ref,
                ano_referencia=ano_ref
            )

            db_session.add(novo_orcamento)
            db_session.commit()

            return jsonify({
                "mensagem": "Orçamento definido com sucesso!",
                "id_orcamento": novo_orcamento.id_orcamento,
                "fk_id_usuario": novo_orcamento.fk_id_usuario,
                "fk_id_categoria": novo_orcamento.fk_id_categoria,
                "categoria": categoria.nome,
                "valor_limite": float(novo_orcamento.valor_limite),
                "mes_referencia": novo_orcamento.mes_referencia,
                "ano_referencia": novo_orcamento.ano_referencia
            }), 201

        # GET: LISTAR ORÇAMENTOS
        fk_id_usuario = request.args.get('fk_id_usuario', type=int)
        mes = request.args.get('mes', type=int)
        ano = request.args.get('ano', type=int)

        query = db_session.query(
            Orcamento,
            Categoria_financeira
        ).join(
            Categoria_financeira,
            Orcamento.fk_id_categoria == Categoria_financeira.id_categoria
        )

        # 7. RESTRINGIR ACESSO AOS ORÇAMENTOS
        if usuario_logado.perfil == "admin":
            if fk_id_usuario is not None:
                query = query.filter(
                    Orcamento.fk_id_usuario == fk_id_usuario
                )
        else:
            query = query.filter(
                Orcamento.fk_id_usuario == usuario_logado.id_usuario
            )

        # 8. APLICAR FILTROS
        if mes is not None:
            if mes < 1 or mes > 12:
                return jsonify({"erro": "Mês inválido."}), 400

            query = query.filter(
                Orcamento.mes_referencia == mes
            )

        if ano is not None:
            if ano < 2000 or ano > 2100:
                return jsonify({"erro": "Ano inválido."}), 400

            query = query.filter(
                Orcamento.ano_referencia == ano
            )

        resultados = query.order_by(
            Orcamento.ano_referencia.desc(),
            Orcamento.mes_referencia.desc()
        ).all()

        lista = [{
            "id_orcamento": orc.id_orcamento,
            "fk_id_usuario": orc.fk_id_usuario,
            "fk_id_categoria": orc.fk_id_categoria,
            "nome_categoria": cat.nome,
            "valor_limite": float(orc.valor_limite),
            "mes_referencia": orc.mes_referencia,
            "ano_referencia": orc.ano_referencia
        } for orc, cat in resultados]

        return jsonify({
            "orcamentos": lista,
            "total": len(lista)
        }), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao gerenciar orçamentos.")

        return jsonify({
            "erro": "Ocorreu um erro ao processar os orçamentos."
        }), 500

@app.route('/orcamentos/<int:id_orcamento>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_orcamento(id_orcamento):
    from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

    try:
        # 1. IDENTIFICAR USUÁRIO AUTENTICADO
        usuario_logado_id = get_jwt_identity()

        usuario_logado = db_session.query(Usuario).filter_by(
            id_usuario=usuario_logado_id
        ).first()

        if not usuario_logado:
            return jsonify({"erro": "Usuário não encontrado."}), 404

        # 2. BUSCAR ORÇAMENTO
        orcamento = db_session.query(Orcamento).filter_by(
            id_orcamento=id_orcamento
        ).first()

        if not orcamento:
            return jsonify({"erro": "Orçamento não encontrado."}), 404

        # 3. VERIFICAR PERMISSÃO
        if (
            usuario_logado.perfil != "admin"
            and orcamento.fk_id_usuario != usuario_logado.id_usuario
        ):
            return jsonify({
                "erro": "Você não tem permissão para gerenciar este orçamento."
            }), 403

        # PUT: ATUALIZAR ORÇAMENTO
        if request.method == 'PUT':
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict) or not dados:
                return jsonify({"erro": "Envie os dados para atualização em JSON."}), 400

            # 4. VALIDAR VALOR LIMITE
            if 'valor_limite' in dados:
                try:
                    valor_limite = Decimal(str(dados['valor_limite']))
                except (InvalidOperation, ValueError, TypeError):
                    return jsonify({"erro": "Valor limite inválido."}), 400

                if not valor_limite.is_finite() or valor_limite <= 0:
                    return jsonify({
                        "erro": "O valor limite deve ser maior que zero."
                    }), 400

                orcamento.valor_limite = valor_limite.quantize(
                    Decimal("0.01"),
                    rounding=ROUND_HALF_UP
                )

            # 5. VALIDAR MÊS
            if 'mes_referencia' in dados:
                mes = dados['mes_referencia']

                if (
                    isinstance(mes, bool)
                    or not isinstance(mes, int)
                    or mes < 1
                    or mes > 12
                ):
                    return jsonify({
                        "erro": "Mês de referência deve estar entre 1 e 12."
                    }), 400

                orcamento.mes_referencia = mes

            # 6. VALIDAR ANO
            if 'ano_referencia' in dados:
                ano = dados['ano_referencia']

                if (
                    isinstance(ano, bool)
                    or not isinstance(ano, int)
                    or ano < 2000
                    or ano > 2100
                ):
                    return jsonify({"erro": "Ano de referência inválido."}), 400

                orcamento.ano_referencia = ano

            # 7. VERIFICAR DUPLICIDADE
            existente = db_session.query(Orcamento).filter(
                Orcamento.fk_id_usuario == orcamento.fk_id_usuario,
                Orcamento.fk_id_categoria == orcamento.fk_id_categoria,
                Orcamento.mes_referencia == orcamento.mes_referencia,
                Orcamento.ano_referencia == orcamento.ano_referencia,
                Orcamento.id_orcamento != orcamento.id_orcamento
            ).first()

            if existente:
                db_session.rollback()
                return jsonify({
                    "erro": "Já existe um orçamento para esta categoria neste mês e ano."
                }), 409

            db_session.commit()

            return jsonify({
                "mensagem": "Orçamento atualizado com sucesso!",
                "id_orcamento": orcamento.id_orcamento,
                "valor_limite": float(orcamento.valor_limite),
                "mes_referencia": orcamento.mes_referencia,
                "ano_referencia": orcamento.ano_referencia
            }), 200

        # DELETE: EXCLUIR ORÇAMENTO
        elif request.method == 'DELETE':
            db_session.delete(orcamento)
            db_session.commit()

            return jsonify({
                "mensagem": "Orçamento deletado com sucesso!"
            }), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao gerenciar orçamento.")

        return jsonify({
            "erro": "Ocorreu um erro ao processar o orçamento."
        }), 500


@app.route('/metas_financeiras/<int:id_meta>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_meta_financeira(id_meta):
    from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

    try:
        # 1. IDENTIFICAR USUÁRIO AUTENTICADO
        usuario_logado_id = get_jwt_identity()

        usuario_logado = db_session.query(Usuario).filter_by(
            id_usuario=usuario_logado_id
        ).first()

        if not usuario_logado:
            return jsonify({"erro": "Usuário não encontrado."}), 404

        # 2. BUSCAR META FINANCEIRA
        meta = db_session.query(Meta_financeira).filter_by(
            id_meta=id_meta
        ).first()

        if not meta:
            return jsonify({"erro": "Meta financeira não encontrada."}), 404

        # 3. VERIFICAR PERMISSÃO
        if (
            usuario_logado.perfil != "admin"
            and meta.fk_id_usuario != usuario_logado.id_usuario
        ):
            return jsonify({
                "erro": "Você não tem permissão para gerenciar esta meta."
            }), 403

        # PUT: ATUALIZAR META FINANCEIRA
        if request.method == 'PUT':
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict) or not dados:
                return jsonify({
                    "erro": "Envie os dados para atualização em JSON."
                }), 400

            # 4. VALIDAR NOME DA META
            if 'nome_meta' in dados:
                nome_meta = dados['nome_meta']

                if not isinstance(nome_meta, str) or not nome_meta.strip():
                    return jsonify({"erro": "Nome da meta inválido."}), 400

                nome_meta = nome_meta.strip()

                if len(nome_meta) > 150:
                    return jsonify({
                        "erro": "O nome da meta deve ter até 150 caracteres."
                    }), 400

                meta.nome_meta = nome_meta

            # 5. VALIDAR DESCRIÇÃO
            if 'descricao' in dados:
                descricao = dados['descricao']

                if descricao is not None and not isinstance(descricao, str):
                    return jsonify({
                        "erro": "A descrição deve ser um texto."
                    }), 400

                meta.descricao = descricao

            # 6. VALIDAR VALOR OBJETIVO
            if 'valor_objetivo' in dados:
                try:
                    valor_objetivo = Decimal(str(dados['valor_objetivo']))
                except (InvalidOperation, ValueError, TypeError):
                    return jsonify({"erro": "Valor objetivo inválido."}), 400

                if not valor_objetivo.is_finite() or valor_objetivo <= 0:
                    return jsonify({
                        "erro": "O valor objetivo deve ser maior que zero."
                    }), 400

                meta.valor_objetivo = valor_objetivo.quantize(
                    Decimal("0.01"),
                    rounding=ROUND_HALF_UP
                )

            # 7. VALIDAR VALOR ATUAL
            if 'valor_atual' in dados:
                try:
                    valor_atual = Decimal(str(dados['valor_atual']))
                except (InvalidOperation, ValueError, TypeError):
                    return jsonify({"erro": "Valor atual inválido."}), 400

                if not valor_atual.is_finite() or valor_atual < 0:
                    return jsonify({
                        "erro": "O valor atual não pode ser negativo."
                    }), 400

                meta.valor_atual = valor_atual.quantize(
                    Decimal("0.01"),
                    rounding=ROUND_HALF_UP
                )

            # 8. VALIDAR DATA LIMITE
            if 'data_limite' in dados:
                try:
                    data_limite = (
                        datetime.fromisoformat(dados['data_limite'])
                        if dados['data_limite']
                        else None
                    )
                except (ValueError, TypeError):
                    return jsonify({
                        "erro": "Data limite inválida. Utilize YYYY-MM-DD."
                    }), 400

                if data_limite and data_limite.date() < meta.data_inicio.date():
                    return jsonify({
                        "erro": "A data limite não pode ser anterior à data de início."
                    }), 400

                meta.data_limite = data_limite

            # 9. CALCULAR STATUS AUTOMATICAMENTE
            if meta.valor_atual >= meta.valor_objetivo:
                meta.status = "CONCLUIDA"
            else:
                meta.status = "EM_ANDAMENTO"

            db_session.commit()

            progresso = min(
                float(meta.valor_atual / meta.valor_objetivo * 100),
                100.0
            )

            return jsonify({
                "mensagem": "Meta financeira atualizada com sucesso!",
                "id_meta": meta.id_meta,
                "nome_meta": meta.nome_meta,
                "valor_objetivo": float(meta.valor_objetivo),
                "valor_atual": float(meta.valor_atual),
                "progresso_percentual": round(progresso, 2),
                "data_limite": meta.data_limite.isoformat() if meta.data_limite else None,
                "status": meta.status
            }), 200

        # DELETE: EXCLUIR META FINANCEIRA
        elif request.method == 'DELETE':

            # 10. EXCLUIR APORTES VINCULADOS
            db_session.query(Aporte_meta).filter_by(
                fk_id_meta=id_meta
            ).delete(synchronize_session=False)

            # 11. EXCLUIR META
            db_session.delete(meta)
            db_session.commit()

            return jsonify({
                "mensagem": "Meta financeira e seus aportes foram deletados com sucesso!"
            }), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao gerenciar meta financeira.")

        return jsonify({
            "erro": "Ocorreu um erro ao processar a meta financeira."
        }), 500

@app.route('/aportes_metas', methods=['GET', 'POST'])
@jwt_required()
def api_aportes_metas():
    from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

    try:
        # 1. IDENTIFICAR USUÁRIO AUTENTICADO
        usuario_logado_id = get_jwt_identity()

        usuario_logado = db_session.query(Usuario).filter_by(
            id_usuario=usuario_logado_id
        ).first()

        if not usuario_logado:
            return jsonify({"erro": "Usuário não encontrado."}), 404

        # POST: REGISTRAR APORTE
        if request.method == 'POST':
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict):
                return jsonify({"erro": "Envie um JSON válido."}), 400

            fk_id_meta = dados.get('fk_id_meta')
            valor = dados.get('valor')
            descricao = dados.get('descricao')

            if fk_id_meta is None or valor is None:
                return jsonify({
                    "erro": "Campos obrigatórios: 'fk_id_meta' e 'valor'."
                }), 400

            if (
                isinstance(fk_id_meta, bool)
                or not isinstance(fk_id_meta, int)
                or fk_id_meta <= 0
            ):
                return jsonify({"erro": "ID da meta inválido."}), 400

            # 2. BUSCAR META
            meta = db_session.query(Meta_financeira).filter_by(
                id_meta=fk_id_meta
            ).first()

            if not meta:
                return jsonify({"erro": "Meta financeira não encontrada."}), 404

            # 3. VERIFICAR PROPRIETÁRIO DA META
            if (
                usuario_logado.perfil != "admin"
                and meta.fk_id_usuario != usuario_logado.id_usuario
            ):
                return jsonify({
                    "erro": "Você não tem permissão para realizar aportes nesta meta."
                }), 403

            # 4. VALIDAR VALOR DO APORTE
            try:
                valor_aporte = Decimal(str(valor))
            except (InvalidOperation, ValueError, TypeError):
                return jsonify({"erro": "Valor do aporte inválido."}), 400

            if not valor_aporte.is_finite() or valor_aporte <= 0:
                return jsonify({
                    "erro": "O valor do aporte deve ser maior que zero."
                }), 400

            valor_aporte = valor_aporte.quantize(
                Decimal("0.01"),
                rounding=ROUND_HALF_UP
            )

            # 5. VALIDAR DESCRIÇÃO
            if descricao is not None and not isinstance(descricao, str):
                return jsonify({
                    "erro": "A descrição deve ser um texto."
                }), 400

            # 6. REGISTRAR APORTE
            novo_aporte = Aporte_meta(
                fk_id_meta=meta.id_meta,
                valor=valor_aporte,
                descricao=descricao
            )

            db_session.add(novo_aporte)

            # 7. ATUALIZAR VALOR ACUMULADO DA META
            novo_saldo_meta = (
                Decimal(str(meta.valor_atual)) + valor_aporte
            ).quantize(
                Decimal("0.01"),
                rounding=ROUND_HALF_UP
            )

            meta.valor_atual = novo_saldo_meta

            # 8. ATUALIZAR STATUS DA META
            if novo_saldo_meta >= Decimal(str(meta.valor_objetivo)):
                meta.status = "CONCLUIDA"
            else:
                meta.status = "EM_ANDAMENTO"

            db_session.commit()

            progresso = min(
                float(
                    novo_saldo_meta /
                    Decimal(str(meta.valor_objetivo)) * 100
                ),
                100.0
            )

            return jsonify({
                "mensagem": "Aporte registrado e saldo da meta atualizado com sucesso!",
                "id_aporte": novo_aporte.id_aporte,
                "fk_id_meta": meta.id_meta,
                "valor_aportado": float(valor_aporte),
                "novo_valor_atual_meta": float(novo_saldo_meta),
                "progresso_percentual": round(progresso, 2),
                "status_meta": meta.status,
                "data_aporte": novo_aporte.data_aporte.isoformat() if novo_aporte.data_aporte else None
            }), 201

        # GET: LISTAR APORTES
        fk_id_meta = request.args.get('fk_id_meta', type=int)

        query = db_session.query(Aporte_meta).join(
            Meta_financeira,
            Aporte_meta.fk_id_meta == Meta_financeira.id_meta
        )

        # 9. RESTRINGIR ACESSO AOS APORTES
        if usuario_logado.perfil != "admin":
            query = query.filter(
                Meta_financeira.fk_id_usuario == usuario_logado.id_usuario
            )

        # 10. FILTRAR POR META
        if fk_id_meta is not None:
            if fk_id_meta <= 0:
                return jsonify({"erro": "ID da meta inválido."}), 400

            query = query.filter(
                Aporte_meta.fk_id_meta == fk_id_meta
            )

        resultados = query.order_by(
            Aporte_meta.data_aporte.desc()
        ).all()

        lista = [{
            "id_aporte": ap.id_aporte,
            "fk_id_meta": ap.fk_id_meta,
            "valor": float(ap.valor),
            "descricao": ap.descricao,
            "data_aporte": ap.data_aporte.isoformat() if ap.data_aporte else None
        } for ap in resultados]

        return jsonify({
            "aportes_metas": lista,
            "total": len(lista)
        }), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao gerenciar aportes das metas.")

        return jsonify({
            "erro": "Ocorreu um erro ao processar os aportes."
        }), 500


@app.route('/metas_financeiras', methods=['GET', 'POST'])
@jwt_required()
def api_metas_financeiras():
    from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

    try:
        # 1. IDENTIFICAR USUÁRIO AUTENTICADO
        usuario_logado_id = get_jwt_identity()

        usuario_logado = db_session.query(Usuario).filter_by(
            id_usuario=usuario_logado_id
        ).first()

        if not usuario_logado:
            return jsonify({"erro": "Usuário não encontrado."}), 404

        # POST: CRIAR META FINANCEIRA
        if request.method == 'POST':
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict):
                return jsonify({"erro": "Envie um JSON válido."}), 400

            nome_meta = dados.get('nome_meta')

            if not isinstance(nome_meta, str) or not nome_meta.strip():
                return jsonify({"erro": "O nome da meta é obrigatório."}), 400

            nome_meta = nome_meta.strip()

            if len(nome_meta) > 150:
                return jsonify({
                    "erro": "O nome da meta deve ter até 150 caracteres."
                }), 400

            # 2. VALIDAR VALOR OBJETIVO
            try:
                valor_objetivo = Decimal(str(dados.get('valor_objetivo')))
            except (InvalidOperation, ValueError, TypeError):
                return jsonify({"erro": "Valor objetivo inválido."}), 400

            if not valor_objetivo.is_finite() or valor_objetivo <= 0:
                return jsonify({
                    "erro": "O valor objetivo deve ser maior que zero."
                }), 400

            valor_objetivo = valor_objetivo.quantize(
                Decimal("0.01"),
                rounding=ROUND_HALF_UP
            )

            # 3. VALIDAR DESCRIÇÃO
            descricao = dados.get('descricao')

            if descricao is not None and not isinstance(descricao, str):
                return jsonify({
                    "erro": "A descrição deve ser um texto."
                }), 400

            # 4. VALIDAR DATA DE INÍCIO
            try:
                data_inicio = (
                    datetime.fromisoformat(dados['data_inicio'])
                    if dados.get('data_inicio')
                    else datetime.now()
                )
            except (ValueError, TypeError):
                return jsonify({
                    "erro": "Data de início inválida. Utilize YYYY-MM-DD."
                }), 400

            # 5. VALIDAR DATA LIMITE
            try:
                data_limite = (
                    datetime.fromisoformat(dados['data_limite'])
                    if dados.get('data_limite')
                    else None
                )
            except (ValueError, TypeError):
                return jsonify({
                    "erro": "Data limite inválida. Utilize YYYY-MM-DD."
                }), 400

            if data_limite and data_limite.date() < data_inicio.date():
                return jsonify({
                    "erro": "A data limite não pode ser anterior à data de início."
                }), 400

            # 6. CRIAR META COM SALDO INICIAL ZERO
            nova_meta = Meta_financeira(
                fk_id_usuario=usuario_logado.id_usuario,
                nome_meta=nome_meta,
                descricao=descricao,
                valor_objetivo=valor_objetivo,
                valor_atual=Decimal("0.00"),
                data_inicio=data_inicio,
                data_limite=data_limite,
                status="EM_ANDAMENTO"
            )

            db_session.add(nova_meta)
            db_session.commit()

            return jsonify({
                "mensagem": "Meta financeira criada com sucesso!",
                "id_meta": nova_meta.id_meta,
                "nome_meta": nova_meta.nome_meta,
                "descricao": nova_meta.descricao,
                "valor_objetivo": float(nova_meta.valor_objetivo),
                "valor_atual": 0.0,
                "progresso_percentual": 0.0,
                "data_inicio": nova_meta.data_inicio.isoformat(),
                "data_limite": nova_meta.data_limite.isoformat() if nova_meta.data_limite else None,
                "status": nova_meta.status
            }), 201

        # GET: LISTAR METAS FINANCEIRAS
        fk_id_usuario = request.args.get('fk_id_usuario', type=int)
        status = request.args.get('status', '').strip().upper()

        query = db_session.query(Meta_financeira)

        # 7. RESTRINGIR ACESSO ÀS METAS
        if usuario_logado.perfil == "admin":
            if fk_id_usuario is not None:
                query = query.filter(
                    Meta_financeira.fk_id_usuario == fk_id_usuario
                )
        else:
            query = query.filter(
                Meta_financeira.fk_id_usuario == usuario_logado.id_usuario
            )

        # 8. VALIDAR FILTRO DE STATUS
        if status:
            if status not in ["CONCLUIDA", "EM_ANDAMENTO"]:
                return jsonify({"erro": "Status inválido."}), 400

            query = query.filter(
                Meta_financeira.status == status
            )

        resultados = query.order_by(
            Meta_financeira.id_meta.desc()
        ).all()

        lista = []

        for meta in resultados:

            # 9. CALCULAR SALDO PELA SOMA DOS APORTES
            soma_aportes = db_session.query(
                func.coalesce(func.sum(Aporte_meta.valor), 0)
            ).filter_by(
                fk_id_meta=meta.id_meta
            ).scalar()

            valor_atual = Decimal(str(soma_aportes)).quantize(
                Decimal("0.01"),
                rounding=ROUND_HALF_UP
            )

            # 10. ATUALIZAR SALDO E STATUS
            valor_objetivo = Decimal(str(meta.valor_objetivo))

            meta.valor_atual = valor_atual

            if valor_atual >= valor_objetivo:
                meta.status = "CONCLUIDA"
            else:
                meta.status = "EM_ANDAMENTO"

            progresso = min(
                float((valor_atual / valor_objetivo) * 100),
                100.0
            )

            lista.append({
                "id_meta": meta.id_meta,
                "fk_id_usuario": meta.fk_id_usuario,
                "nome_meta": meta.nome_meta,
                "descricao": meta.descricao,
                "valor_objetivo": float(valor_objetivo),
                "valor_atual": float(valor_atual),
                "progresso_percentual": round(progresso, 2),
                "data_inicio": meta.data_inicio.isoformat() if meta.data_inicio else None,
                "data_limite": meta.data_limite.isoformat() if meta.data_limite else None,
                "status": meta.status
            })

        # 11. SALVAR SALDOS RECALCULADOS
        db_session.commit()

        return jsonify({
            "metas_financeiras": lista,
            "total": len(lista)
        }), 200

    except Exception:
        db_session.rollback()
        app.logger.exception("Erro ao gerenciar metas financeiras.")

        return jsonify({
            "erro": "Ocorreu um erro ao processar as metas financeiras."
        }), 500


@app.route('/planejamentos_financeiros', methods=['GET', 'POST'])
@jwt_required()
def api_planejamentos_financeiros():
    id_usuario_logado = int(get_jwt_identity())

    usuario_logado = db_session.query(Usuario).filter_by(
        id_usuario=id_usuario_logado
    ).first()

    if not usuario_logado:
        return jsonify({"erro": "Usuário autenticado não encontrado."}), 404

    # POST: CRIAR PLANEJAMENTO FINANCEIRO
    if request.method == 'POST':
        try:
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict):
                return jsonify({"erro": "JSON inválido ou não informado."}), 400

            renda_mensal = dados.get('renda_mensal')
            gasto_mensal = dados.get('gasto_mensal_estimado')

            if renda_mensal is None or gasto_mensal is None:
                return jsonify({
                    "erro": "Campos obrigatórios: 'renda_mensal' e 'gasto_mensal_estimado'."
                }), 400

            try:
                renda = Decimal(str(renda_mensal))
                gasto = Decimal(str(gasto_mensal))

                if not renda.is_finite() or not gasto.is_finite():
                    raise InvalidOperation

                renda = renda.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                gasto = gasto.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

            except (InvalidOperation, ValueError, TypeError):
                return jsonify({
                    "erro": "Renda e gasto devem ser valores numéricos válidos."
                }), 400

            if renda <= 0:
                return jsonify({"erro": "A renda mensal deve ser maior que zero."}), 400

            if gasto < 0:
                return jsonify({"erro": "O gasto mensal não pode ser negativo."}), 400

            # CALCULAR PERCENTUAL DE POUPANÇA
            sobra = max(Decimal("0.00"), renda - gasto)

            if dados.get('percentual_poupanca') is not None:
                try:
                    perc_poupanca = Decimal(str(dados['percentual_poupanca']))

                    if not perc_poupanca.is_finite():
                        raise InvalidOperation

                    if perc_poupanca < 0 or perc_poupanca > 100:
                        return jsonify({
                            "erro": "O percentual de poupança deve estar entre 0 e 100."
                        }), 400

                    perc_poupanca = perc_poupanca.quantize(
                        Decimal("0.01"),
                        rounding=ROUND_HALF_UP
                    )

                except (InvalidOperation, ValueError, TypeError):
                    return jsonify({
                        "erro": "Percentual de poupança inválido."
                    }), 400
            else:
                perc_poupanca = (
                    (sobra / renda) * Decimal("100")
                ).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

            # CALCULAR RESERVA DE EMERGÊNCIA
            if dados.get('valor_reserva_emergencia') is not None:
                try:
                    reserva_emergencia = Decimal(
                        str(dados['valor_reserva_emergencia'])
                    )

                    if not reserva_emergencia.is_finite():
                        raise InvalidOperation

                    reserva_emergencia = reserva_emergencia.quantize(
                        Decimal("0.01"),
                        rounding=ROUND_HALF_UP
                    )

                except (InvalidOperation, ValueError, TypeError):
                    return jsonify({
                        "erro": "Valor da reserva de emergência inválido."
                    }), 400
            else:
                reserva_emergencia = (gasto * Decimal("6")).quantize(
                    Decimal("0.01"),
                    rounding=ROUND_HALF_UP
                )

            if reserva_emergencia < 0:
                return jsonify({
                    "erro": "A reserva de emergência não pode ser negativa."
                }), 400

            novo_planejamento = Planejamento_financeiro(
                fk_id_usuario=id_usuario_logado,
                renda_mensal=renda,
                gasto_mensal_estimado=gasto,
                percentual_poupanca=perc_poupanca,
                valor_reserva_emergencia=reserva_emergencia
            )

            db_session.add(novo_planejamento)
            db_session.commit()

            return jsonify({
                "mensagem": "Planejamento financeiro criado com sucesso!",
                "id_planejamento": novo_planejamento.id_planejamento,
                "fk_id_usuario": novo_planejamento.fk_id_usuario,
                "renda_mensal": float(novo_planejamento.renda_mensal),
                "gasto_mensal_estimado": float(novo_planejamento.gasto_mensal_estimado),
                "percentual_poupanca": float(novo_planejamento.percentual_poupanca),
                "valor_reserva_emergencia": float(novo_planejamento.valor_reserva_emergencia),
                "data_atualizacao": (
                    novo_planejamento.data_atualizacao.isoformat()
                    if novo_planejamento.data_atualizacao else None
                )
            }), 201

        except Exception:
            db_session.rollback()
            app.logger.exception("Erro ao criar planejamento financeiro.")
            return jsonify({
                "erro": "Não foi possível criar o planejamento financeiro."
            }), 500

    # GET: LISTAR PLANEJAMENTOS FINANCEIROS
    try:
        fk_id_usuario = request.args.get('fk_id_usuario', type=int)

        query = db_session.query(Planejamento_financeiro)

        # ADMIN: PODE VISUALIZAR TODOS OU FILTRAR POR USUÁRIO
        if usuario_logado.perfil == "admin":
            if fk_id_usuario is not None:
                query = query.filter_by(fk_id_usuario=fk_id_usuario)

        # USUÁRIO COMUM: VISUALIZA SOMENTE OS PRÓPRIOS PLANEJAMENTOS
        else:
            query = query.filter_by(fk_id_usuario=id_usuario_logado)

        resultados = query.order_by(
            Planejamento_financeiro.data_atualizacao.desc()
        ).all()

        lista = [{
            "id_planejamento": p.id_planejamento,
            "fk_id_usuario": p.fk_id_usuario,
            "renda_mensal": float(p.renda_mensal),
            "gasto_mensal_estimado": float(p.gasto_mensal_estimado),
            "percentual_poupanca": float(p.percentual_poupanca),
            "valor_reserva_emergencia": float(p.valor_reserva_emergencia),
            "data_atualizacao": (
                p.data_atualizacao.isoformat()
                if p.data_atualizacao else None
            )
        } for p in resultados]

        return jsonify({
            "planejamentos": lista,
            "total": len(lista)
        }), 200

    except Exception:
        app.logger.exception("Erro ao listar planejamentos financeiros.")
        return jsonify({
            "erro": "Não foi possível listar os planejamentos financeiros."
        }), 500



@app.route('/planejamentos_financeiros/<int:id_planejamento>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_planejamento_financeiro(id_planejamento):
    id_usuario_logado = int(get_jwt_identity())

    usuario_logado = db_session.query(Usuario).filter_by(
        id_usuario=id_usuario_logado
    ).first()

    if not usuario_logado:
        return jsonify({"erro": "Usuário autenticado não encontrado."}), 404

    plan = db_session.query(Planejamento_financeiro).filter_by(
        id_planejamento=id_planejamento
    ).first()

    if not plan:
        return jsonify({"erro": "Planejamento financeiro não encontrado."}), 404

    # VERIFICAR PERMISSÃO
    if (
        usuario_logado.perfil != "admin"
        and plan.fk_id_usuario != id_usuario_logado
    ):
        return jsonify({
            "erro": "Você não tem permissão para gerenciar este planejamento."
        }), 403

    # PUT: ATUALIZAR PLANEJAMENTO FINANCEIRO
    if request.method == 'PUT':
        try:
            dados = request.get_json(silent=True)

            if not isinstance(dados, dict) or not dados:
                return jsonify({
                    "erro": "Informe os dados que deseja atualizar."
                }), 400

            # VALIDAR RENDA MENSAL
            if 'renda_mensal' in dados:
                try:
                    renda = Decimal(str(dados['renda_mensal']))

                    if not renda.is_finite() or renda <= 0:
                        raise InvalidOperation

                    plan.renda_mensal = renda.quantize(
                        Decimal("0.01"),
                        rounding=ROUND_HALF_UP
                    )

                except (InvalidOperation, ValueError, TypeError):
                    return jsonify({
                        "erro": "A renda mensal deve ser um valor válido maior que zero."
                    }), 400

            # VALIDAR GASTO MENSAL
            if 'gasto_mensal_estimado' in dados:
                try:
                    gasto = Decimal(str(dados['gasto_mensal_estimado']))

                    if not gasto.is_finite() or gasto < 0:
                        raise InvalidOperation

                    plan.gasto_mensal_estimado = gasto.quantize(
                        Decimal("0.01"),
                        rounding=ROUND_HALF_UP
                    )

                except (InvalidOperation, ValueError, TypeError):
                    return jsonify({
                        "erro": "O gasto mensal deve ser um valor válido e não negativo."
                    }), 400

            # VALIDAR PERCENTUAL DE POUPANÇA
            if 'percentual_poupanca' in dados:
                try:
                    percentual = Decimal(str(dados['percentual_poupanca']))

                    if (
                        not percentual.is_finite()
                        or percentual < 0
                        or percentual > 100
                    ):
                        raise InvalidOperation

                    plan.percentual_poupanca = percentual.quantize(
                        Decimal("0.01"),
                        rounding=ROUND_HALF_UP
                    )

                except (InvalidOperation, ValueError, TypeError):
                    return jsonify({
                        "erro": "O percentual de poupança deve estar entre 0 e 100."
                    }), 400

            # VALIDAR RESERVA DE EMERGÊNCIA
            if 'valor_reserva_emergencia' in dados:
                try:
                    reserva = Decimal(
                        str(dados['valor_reserva_emergencia'])
                    )

                    if not reserva.is_finite() or reserva < 0:
                        raise InvalidOperation

                    plan.valor_reserva_emergencia = reserva.quantize(
                        Decimal("0.01"),
                        rounding=ROUND_HALF_UP
                    )

                except (InvalidOperation, ValueError, TypeError):
                    return jsonify({
                        "erro": "A reserva de emergência deve ser um valor válido e não negativo."
                    }), 400

            db_session.commit()

            return jsonify({
                "mensagem": "Planejamento financeiro atualizado com sucesso!",
                "id_planejamento": plan.id_planejamento,
                "fk_id_usuario": plan.fk_id_usuario,
                "renda_mensal": float(plan.renda_mensal),
                "gasto_mensal_estimado": float(plan.gasto_mensal_estimado),
                "percentual_poupanca": float(plan.percentual_poupanca),
                "valor_reserva_emergencia": float(plan.valor_reserva_emergencia),
                "data_atualizacao": (
                    plan.data_atualizacao.isoformat()
                    if plan.data_atualizacao else None
                )
            }), 200

        except Exception:
            db_session.rollback()
            app.logger.exception("Erro ao atualizar planejamento financeiro.")
            return jsonify({
                "erro": "Não foi possível atualizar o planejamento financeiro."
            }), 500

    # DELETE: EXCLUIR PLANEJAMENTO FINANCEIRO
    elif request.method == 'DELETE':
        try:
            db_session.delete(plan)
            db_session.commit()

            return jsonify({
                "mensagem": "Planejamento financeiro deletado com sucesso!"
            }), 200

        except Exception:
            db_session.rollback()
            app.logger.exception("Erro ao excluir planejamento financeiro.")
            return jsonify({
                "erro": "Não foi possível excluir o planejamento financeiro."
            }), 500



@app.route('/postagens', methods=['GET', 'POST'])
@jwt_required()
def api_postagens():
    if request.method == 'POST':
        try:
            dados = request.get_json(silent=True) or {}
            fk_id_usuario = dados.get('fk_id_usuario')
            texto = (dados.get('texto_publicacao') or '').strip()
            visibilidade = (dados.get('visibilidade') or 'PUBLICO').strip().upper()

            if not fk_id_usuario or not texto:
                return jsonify({"erro": "Campos obrigatórios: 'fk_id_usuario' e 'texto_publicacao'."}), 400

            usuario = db_session.query(Usuario).filter_by(id_usuario=fk_id_usuario).first()
            if not usuario:
                return jsonify({"erro": f"Usuário ID '{fk_id_usuario}' não encontrado."}), 404

            nova_postagem = Postagem(
                fk_id_usuario=fk_id_usuario,
                texto_publicacao=texto,
                visibilidade=visibilidade,
                status='ATIVO'
            )

            db_session.add(nova_postagem)
            db_session.commit()

            return jsonify({
                "mensagem": "Postagem publicada com sucesso!",
                "id_postagem": nova_postagem.id_postagem,
                "autor": usuario.nome,
                "texto_publicacao": nova_postagem.texto_publicacao,
                "visibilidade": nova_postagem.visibilidade,
                "data_publicacao": nova_postagem.data_publicacao.isoformat() if nova_postagem.data_publicacao else None
            }), 201

        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao publicar postagem: {str(e)}"}), 500

    # GET: Feed paginado com dados do autor e contagem de engajamento
    page = request.args.get('page', 1, type=int)
    per_page = 10
    fk_id_usuario = request.args.get('fk_id_usuario', type=int)

    try:
        query = db_session.query(Postagem, Usuario).join(
            Usuario, Postagem.fk_id_usuario == Usuario.id_usuario
        ).filter(Postagem.status == 'ATIVO')

        if fk_id_usuario:
            query = query.filter(Postagem.fk_id_usuario == fk_id_usuario)

        total = query.count()
        resultados = query.order_by(Postagem.data_publicacao.desc()).offset((page - 1) * per_page).limit(per_page).all()

        lista = []
        for post, autor in resultados:
            qtd_curtidas = db_session.query(Curtida).filter_by(fk_id_postagem=post.id_postagem).count()
            qtd_comentarios = db_session.query(Comentario).filter_by(fk_id_postagem=post.id_postagem).count()

            lista.append({
                "id_postagem": post.id_postagem,
                "fk_id_usuario": post.fk_id_usuario,
                "autor_nome": autor.nome,
                "autor_foto": autor.foto_perfil,
                "texto_publicacao": post.texto_publicacao,
                "visibilidade": post.visibilidade,
                "total_curtidas": qtd_curtidas,
                "total_comentarios": qtd_comentarios,
                "data_publicacao": post.data_publicacao.isoformat() if post.data_publicacao else None
            })

        return jsonify({
            "postagens": lista,
            "current_page": page,
            "total_pages": (total + per_page - 1) // per_page,
            "total_registros": total
        }), 200
    except Exception as e:
        return jsonify({"erro": f"Erro ao listar postagens: {str(e)}"}), 500


@app.route('/postagens/<int:id_postagem>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_postagem(id_postagem):
    post = db_session.query(Postagem).filter_by(id_postagem=id_postagem).first()
    if not post:
        return jsonify({"erro": "Postagem não encontrada."}), 404

    if request.method == 'PUT':
        try:
            dados = request.get_json(silent=True) or {}
            if 'texto_publicacao' in dados and dados['texto_publicacao']:
                post.texto_publicacao = dados['texto_publicacao'].strip()
            if 'visibilidade' in dados and dados['visibilidade']:
                post.visibilidade = dados['visibilidade'].strip().upper()
            if 'status' in dados and dados['status']:
                post.status = dados['status'].strip().upper()

            db_session.commit()
            return jsonify({"mensagem": "Postagem atualizada com sucesso!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao atualizar postagem: {str(e)}"}), 500

    elif request.method == 'DELETE':
        try:
            db_session.query(Curtida).filter_by(fk_id_postagem=id_postagem).delete()
            db_session.query(Comentario).filter_by(fk_id_postagem=id_postagem).delete()
            db_session.delete(post)
            db_session.commit()
            return jsonify({"mensagem": "Postagem deletada com sucesso!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao deletar postagem: {str(e)}"}), 500

    return jsonify({"erro": "Método não permitido."}), 405

@app.route('/comentarios', methods=['GET', 'POST'])
@jwt_required()
def api_comentarios():
    if request.method == 'POST':
        try:
            dados = request.get_json(silent=True) or {}
            fk_id_usuario = dados.get('fk_id_usuario')
            fk_id_postagem = dados.get('fk_id_postagem')
            conteudo = (dados.get('conteudo') or '').strip()

            if not all([fk_id_usuario, fk_id_postagem, conteudo]):
                return jsonify({"erro": "Campos obrigatórios: 'fk_id_usuario', 'fk_id_postagem' e 'conteudo'."}), 400

            usuario = db_session.query(Usuario).filter_by(id_usuario=fk_id_usuario).first()
            post = db_session.query(Postagem).filter_by(id_postagem=fk_id_postagem).first()

            if not usuario or not post:
                return jsonify({"erro": "Usuário ou postagem não encontrados."}), 404

            novo_comentario = Comentario(
                fk_id_usuario=fk_id_usuario,
                fk_id_postagem=fk_id_postagem,
                conteudo=conteudo
            )

            db_session.add(novo_comentario)
            db_session.commit()

            return jsonify({
                "mensagem": "Comentário adicionado com sucesso!",
                "id_comentario": novo_comentario.id_comentario,
                "autor": usuario.nome,
                "conteudo": novo_comentario.conteudo,
                "data_comentario": novo_comentario.data_comentario.isoformat() if novo_comentario.data_comentario else None
            }), 201

        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao comentar: {str(e)}"}), 500

    # GET: Lista comentários de uma postagem
    fk_id_postagem = request.args.get('fk_id_postagem', type=int)
    try:
        query = db_session.query(Comentario, Usuario).join(
            Usuario, Comentario.fk_id_usuario == Usuario.id_usuario
        )
        if fk_id_postagem:
            query = query.filter(Comentario.fk_id_postagem == fk_id_postagem)

        resultados = query.order_by(Comentario.data_comentario.asc()).all()

        lista = [{
            "id_comentario": c.id_comentario,
            "fk_id_postagem": c.fk_id_postagem,
            "fk_id_usuario": c.fk_id_usuario,
            "autor_nome": u.nome,
            "autor_foto": u.foto_perfil,
            "conteudo": c.conteudo,
            "data_comentario": c.data_comentario.isoformat() if c.data_comentario else None
        } for c, u in resultados]

        return jsonify({"comentarios": lista, "total": len(lista)}), 200
    except Exception as e:
        return jsonify({"erro": f"Erro ao listar comentários: {str(e)}"}), 500

@app.route('/comentarios/<int:id_comentario>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_comentario(id_comentario):
    comentario = db_session.query(Comentario).filter_by(id_comentario=id_comentario).first()
    if not comentario:
        return jsonify({"erro": "Comentário não encontrado."}), 404

    if request.method == 'PUT':
        try:
            dados = request.get_json(silent=True) or {}
            if 'conteudo' in dados and dados['conteudo'].strip():
                comentario.conteudo = dados['conteudo'].strip()
            db_session.commit()
            return jsonify({"mensagem": "Comentário atualizado com sucesso!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao atualizar comentário: {str(e)}"}), 500

    elif request.method == 'DELETE':
        try:
            db_session.delete(comentario)
            db_session.commit()
            return jsonify({"mensagem": "Comentário deletado com sucesso!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao deletar comentário: {str(e)}"}), 500

    return jsonify({"erro": "Método não permitido."}), 405

@app.route('/curtidas', methods=['GET', 'POST'])
@jwt_required()
def api_curtidas():
    if request.method == 'POST':
        try:
            dados = request.get_json(silent=True) or {}
            fk_id_usuario = dados.get('fk_id_usuario')
            fk_id_postagem = dados.get('fk_id_postagem')

            if not fk_id_usuario or not fk_id_postagem:
                return jsonify({"erro": "Campos obrigatórios: 'fk_id_usuario' e 'fk_id_postagem'."}), 400

            curtida_existente = db_session.query(Curtida).filter_by(
                fk_id_usuario=fk_id_usuario,
                fk_id_postagem=fk_id_postagem
            ).first()

            if curtida_existente:
                db_session.delete(curtida_existente)
                db_session.commit()
                total = db_session.query(Curtida).filter_by(fk_id_postagem=fk_id_postagem).count()
                return jsonify({"mensagem": "Curtida removida.", "curtiu": False, "total_curtidas": total}), 200

            nova_curtida = Curtida(fk_id_usuario=fk_id_usuario, fk_id_postagem=fk_id_postagem)
            db_session.add(nova_curtida)
            db_session.commit()

            total = db_session.query(Curtida).filter_by(fk_id_postagem=fk_id_postagem).count()
            return jsonify({"mensagem": "Postagem curtida!", "curtiu": True, "total_curtidas": total}), 201

        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao processar curtida: {str(e)}"}), 500

    fk_id_postagem = request.args.get('fk_id_postagem', type=int)
    query = db_session.query(Curtida)
    if fk_id_postagem:
        query = query.filter_by(fk_id_postagem=fk_id_postagem)

    curtidas = query.all()
    return jsonify({
        "curtidas": [{
            "fk_id_usuario": c.fk_id_usuario,
            "fk_id_postagem": c.fk_id_postagem,
            "data_curtida": c.data_curtida.isoformat() if c.data_curtida else None
        } for c in curtidas],
        "total": len(curtidas)
    }), 200


@app.route('/salas_chat', methods=['GET', 'POST'])
@jwt_required()
def api_salas_chat():
    if request.method == 'POST':
        try:
            dados = request.get_json(silent=True) or {}
            fk_id_usuario = dados.get('fk_id_usuario')
            nome = (dados.get('nome') or '').strip()
            descricao = dados.get('descricao')

            if not fk_id_usuario or not nome:
                return jsonify({"erro": "Campos obrigatórios: 'fk_id_usuario' e 'nome'."}), 400

            usuario = db_session.query(Usuario).filter_by(id_usuario=fk_id_usuario).first()
            if not usuario:
                return jsonify({"erro": f"Usuário ID '{fk_id_usuario}' não encontrado."}), 404

            nova_sala = Sala_chat(
                fk_id_usuario=fk_id_usuario,
                nome=nome,
                descricao=descricao,
                status='ATIVO'
            )
            db_session.add(nova_sala)
            db_session.flush()  # Gera nova_sala.id_sala

            # Já inscreve o criador como participante da sala
            participante = Participante_sala(
                fk_id_sala=nova_sala.id_sala,
                fk_id_usuario=fk_id_usuario,
                status='ATIVO'
            )
            db_session.add(participante)
            db_session.commit()

            return jsonify({
                "mensagem": "Sala de chat criada com sucesso!",
                "id_sala": nova_sala.id_sala,
                "nome": nova_sala.nome,
                "descricao": nova_sala.descricao,
                "criador": usuario.nome
            }), 201

        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao criar sala de chat: {str(e)}"}), 500

    # GET: Listagem de salas ativas
    try:
        salas = db_session.query(Sala_chat).filter_by(status='ATIVO').order_by(Sala_chat.data_criacao.desc()).all()

        lista = [{
            "id_sala": s.id_sala,
            "fk_id_usuario": s.fk_id_usuario,
            "nome": s.nome,
            "descricao": s.descricao,
            "status": s.status,
            "data_criacao": s.data_criacao.isoformat() if s.data_criacao else None
        } for s in salas]

        return jsonify({"salas_chat": lista, "total": len(lista)}), 200
    except Exception as e:
        return jsonify({"erro": f"Erro ao listar salas de chat: {str(e)}"}), 500


@app.route('/salas_chat/<int:id_sala>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_sala_chat(id_sala):
    sala = db_session.query(Sala_chat).filter_by(id_sala=id_sala).first()
    if not sala:
        return jsonify({"erro": "Sala de chat não encontrada."}), 404

    if request.method == 'PUT':
        try:
            dados = request.get_json(silent=True) or {}
            if 'nome' in dados and dados['nome'].strip():
                sala.nome = dados['nome'].strip()
            if 'descricao' in dados:
                sala.descricao = dados['descricao']
            if 'status' in dados and dados['status']:
                sala.status = dados['status'].strip().upper()

            db_session.commit()
            return jsonify({"mensagem": "Sala de chat atualizada com sucesso!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao atualizar sala: {str(e)}"}), 500

    elif request.method == 'DELETE':
        try:
            db_session.query(Mensagem).filter_by(fk_id_sala=id_sala).delete()
            db_session.query(Participante_sala).filter_by(fk_id_sala=id_sala).delete()
            db_session.delete(sala)
            db_session.commit()
            return jsonify({"mensagem": "Sala de chat deletada com sucesso!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao deletar sala: {str(e)}"}), 500

    return jsonify({"erro": "Método não permitido."}), 405


@app.route('/participantes_salas', methods=['GET', 'POST'])
@jwt_required()
def api_participantes_salas():
    if request.method == 'POST':
        try:
            dados = request.get_json(silent=True) or {}
            fk_id_sala = dados.get('fk_id_sala')
            fk_id_usuario = dados.get('fk_id_usuario')

            if not fk_id_sala or not fk_id_usuario:
                return jsonify({"erro": "Campos obrigatórios: 'fk_id_sala' e 'fk_id_usuario'."}), 400

            sala = db_session.query(Sala_chat).filter_by(id_sala=fk_id_sala).first()
            usuario = db_session.query(Usuario).filter_by(id_usuario=fk_id_usuario).first()

            if not sala or not usuario:
                return jsonify({"erro": "Sala de chat ou usuário não encontrados."}), 404

            existente = db_session.query(Participante_sala).filter_by(
                fk_id_sala=fk_id_sala,
                fk_id_usuario=fk_id_usuario
            ).first()

            if existente:
                if existente.status == 'ATIVO':
                    return jsonify({"erro": "Usuário já é participante ativo desta sala."}), 409
                existente.status = 'ATIVO'
                existente.data_entrada = datetime.now()
                db_session.commit()
                return jsonify({"mensagem": "Usuário reativado na sala com sucesso!"}), 200

            novo_part = Participante_sala(
                fk_id_sala=fk_id_sala,
                fk_id_usuario=fk_id_usuario,
                status='ATIVO'
            )
            db_session.add(novo_part)
            db_session.commit()

            return jsonify({
                "mensagem": "Usuário adicionado à sala com sucesso!",
                "fk_id_sala": novo_part.fk_id_sala,
                "fk_id_usuario": novo_part.fk_id_usuario,
                "usuario_nome": usuario.nome
            }), 201

        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao adicionar participante na sala: {str(e)}"}), 500

    # GET: Lista participantes de uma sala
    fk_id_sala = request.args.get('fk_id_sala', type=int)
    try:
        query = db_session.query(Participante_sala, Usuario).join(
            Usuario, Participante_sala.fk_id_usuario == Usuario.id_usuario
        )
        if fk_id_sala:
            query = query.filter(Participante_sala.fk_id_sala == fk_id_sala)

        resultados = query.all()
        lista = [{
            "fk_id_sala": p.fk_id_sala,
            "fk_id_usuario": p.fk_id_usuario,
            "usuario_nome": u.nome,
            "usuario_foto": u.foto_perfil,
            "status": p.status,
            "data_entrada": p.data_entrada.isoformat() if p.data_entrada else None
        } for p, u in resultados]

        return jsonify({"participantes": lista, "total": len(lista)}), 200
    except Exception as e:
        return jsonify({"erro": f"Erro ao listar participantes: {str(e)}"}), 500


@app.route('/participantes_salas/<int:fk_id_sala>/<int:fk_id_usuario>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_participante_sala(fk_id_sala, fk_id_usuario):
    part = db_session.query(Participante_sala).filter_by(
        fk_id_sala=fk_id_sala,
        fk_id_usuario=fk_id_usuario
    ).first()

    if not part:
        return jsonify({"erro": "Participante não encontrado nesta sala."}), 404

    if request.method == 'PUT':
        try:
            dados = request.get_json(silent=True) or {}
            if 'status' in dados and dados['status']:
                part.status = dados['status'].strip().upper()
            db_session.commit()
            return jsonify({"mensagem": "Status do participante atualizado!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao atualizar participante: {str(e)}"}), 500

    elif request.method == 'DELETE':
        try:
            db_session.delete(part)
            db_session.commit()
            return jsonify({"mensagem": "Usuário removido da sala com sucesso!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao remover participante: {str(e)}"}), 500

    return jsonify({"erro": "Método não permitido."}), 405

@app.route('/conversas_privadas', methods=['GET', 'POST'])
@jwt_required()
def api_conversas_privadas():
    if request.method == 'POST':
        try:
            dados = request.get_json(silent=True) or {}
            participantes_ids = dados.get('participantes', [])

            nova_conversa = Conversa_privada(status='ATIVO')
            db_session.add(nova_conversa)
            db_session.flush()  # Gera nova_conversa.id_conversa_privada

            # Se forem enviados IDs de usuários, já vincula na tabela participantes_conversas
            for uid in set(participantes_ids):
                usuario = db_session.query(Usuario).filter_by(id_usuario=uid).first()
                if not usuario:
                    db_session.rollback()
                    return jsonify({"erro": f"Usuário ID '{uid}' não encontrado."}), 404

                db_session.add(Participante_conversa(
                    fk_id_conversa=nova_conversa.id_conversa_privada,
                    fk_id_usuario=uid,
                    status='ATIVO'
                ))

            db_session.commit()

            return jsonify({
                "mensagem": "Conversa privada criada com sucesso!",
                "id_conversa_privada": nova_conversa.id_conversa_privada,
                "status": nova_conversa.status,
                "participantes": list(set(participantes_ids)),
                "data_criacao": nova_conversa.data_criacao.isoformat() if nova_conversa.data_criacao else None
            }), 201

        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao criar conversa privada: {str(e)}"}), 500

    # GET: Lista conversas (com filtro opcional por usuário participante)
    fk_id_usuario = request.args.get('fk_id_usuario', type=int)
    try:
        if fk_id_usuario:
            conversas = db_session.query(Conversa_privada).join(
                Participante_conversa,
                Conversa_privada.id_conversa_privada == Participante_conversa.fk_id_conversa
            ).filter(Participante_conversa.fk_id_usuario == fk_id_usuario).all()
        else:
            conversas = db_session.query(Conversa_privada).all()

        lista = []
        for conv in conversas:
            parts = db_session.query(Participante_conversa, Usuario).join(
                Usuario, Participante_conversa.fk_id_usuario == Usuario.id_usuario
            ).filter(Participante_conversa.fk_id_conversa == conv.id_conversa_privada).all()

            lista.append({
                "id_conversa_privada": conv.id_conversa_privada,
                "status": conv.status,
                "data_criacao": conv.data_criacao.isoformat() if conv.data_criacao else None,
                "participantes": [{
                    "id_usuario": u.id_usuario,
                    "nome": u.nome,
                    "status": pc.status
                } for pc, u in parts]
            })

        return jsonify({"conversas_privadas": lista, "total": len(lista)}), 200
    except Exception as e:
        return jsonify({"erro": f"Erro ao listar conversas privadas: {str(e)}"}), 500


@app.route('/conversas_privadas/<int:id_conversa>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_conversa_privada(id_conversa):
    conv = db_session.query(Conversa_privada).filter_by(id_conversa_privada=id_conversa).first()
    if not conv:
        return jsonify({"erro": "Conversa privada não encontrada."}), 404

    if request.method == 'PUT':
        try:
            dados = request.get_json(silent=True) or {}
            if 'status' in dados and dados['status']:
                conv.status = dados['status'].strip().upper()
            db_session.commit()
            return jsonify({"mensagem": "Conversa privada atualizada!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao atualizar conversa: {str(e)}"}), 500

    elif request.method == 'DELETE':
        try:
            db_session.query(Mensagem).filter_by(fk_id_conversa=id_conversa).delete()
            db_session.query(Participante_conversa).filter_by(fk_id_conversa=id_conversa).delete()
            db_session.delete(conv)
            db_session.commit()
            return jsonify({"mensagem": "Conversa privada deletada com sucesso!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao deletar conversa: {str(e)}"}), 500

    return jsonify({"erro": "Método não permitido."}), 405


@app.route('/participantes_conversas', methods=['POST'])
@jwt_required()
def adicionar_participante_conversa():
    try:
        dados = request.get_json(silent=True) or {}
        fk_id_conversa = dados.get('fk_id_conversa')
        fk_id_usuario = dados.get('fk_id_usuario')

        if not fk_id_conversa or not fk_id_usuario:
            return jsonify({"erro": "Campos obrigatórios: 'fk_id_conversa' e 'fk_id_usuario'."}), 400

        existente = db_session.query(Participante_conversa).filter_by(
            fk_id_conversa=fk_id_conversa,
            fk_id_usuario=fk_id_usuario
        ).first()

        if existente:
            return jsonify({"erro": "Usuário já participa desta conversa."}), 409

        novo = Participante_conversa(
            fk_id_conversa=fk_id_conversa,
            fk_id_usuario=fk_id_usuario,
            status='ATIVO'
        )
        db_session.add(novo)
        db_session.commit()
        return jsonify({"mensagem": "Participante adicionado à conversa!"}), 201
    except Exception as e:
        db_session.rollback()
        return jsonify({"erro": f"Erro ao adicionar participante: {str(e)}"}), 500

@app.route('/participantes_conversas/<int:fk_id_conversa>/<int:fk_id_usuario>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_participante_conversa(fk_id_conversa, fk_id_usuario):
    pc = db_session.query(Participante_conversa).filter_by(
        fk_id_conversa=fk_id_conversa,
        fk_id_usuario=fk_id_usuario
    ).first()

    if not pc:
        return jsonify({"erro": "Participante não encontrado na conversa."}), 404

    if request.method == 'PUT':
        try:
            dados = request.get_json(silent=True) or {}
            if 'status' in dados and dados['status']:
                pc.status = dados['status'].strip().upper()
            db_session.commit()
            return jsonify({"mensagem": "Status atualizado com sucesso!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao atualizar: {str(e)}"}), 500

    elif request.method == 'DELETE':
        try:
            db_session.delete(pc)
            db_session.commit()
            return jsonify({"mensagem": "Participante removido da conversa!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao remover: {str(e)}"}), 500

    return jsonify({"erro": "Método não permitido."}), 405

@app.route('/solicitacoes_conversas', methods=['GET', 'POST'])
@jwt_required()
def api_solicitacoes_conversas():
    if request.method == 'POST':
        try:
            dados = request.get_json(silent=True) or {}
            fk_id_remetente = dados.get('fk_id_remetente')
            fk_id_destinatario = dados.get('fk_id_destinatario')

            if not fk_id_remetente or not fk_id_destinatario:
                return jsonify({"erro": "Campos obrigatórios: 'fk_id_remetente' e 'fk_id_destinatario'."}), 400

            if fk_id_remetente == fk_id_destinatario:
                return jsonify({"erro": "Não é possível enviar solicitação de conversa para si mesmo."}), 400

            # Verifica se há bloqueio entre os usuários
            bloqueio = db_session.query(Bloqueio_usuario).filter(
                ((Bloqueio_usuario.fk_id_bloqueador == fk_id_remetente) & (Bloqueio_usuario.fk_id_bloqueado == fk_id_destinatario)) |
                ((Bloqueio_usuario.fk_id_bloqueador == fk_id_destinatario) & (Bloqueio_usuario.fk_id_bloqueado == fk_id_remetente))
            ).first()
            if bloqueio:
                return jsonify({"erro": "Não é possível enviar solicitação devido a um bloqueio entre os usuários."}), 403

            # Evita solicitação pendente duplicada
            pendente = db_session.query(Solicitacao_conversa).filter_by(
                fk_id_remetente=fk_id_remetente,
                fk_id_destinatario=fk_id_destinatario,
                status='PENDENTE'
            ).first()
            if pendente:
                return jsonify({"erro": "Já existe uma solicitação pendente para este usuário."}), 409

            nova_sol = Solicitacao_conversa(
                fk_id_remetente=fk_id_remetente,
                fk_id_destinatario=fk_id_destinatario,
                status='PENDENTE'
            )
            db_session.add(nova_sol)
            db_session.commit()

            return jsonify({
                "mensagem": "Solicitação de conversa enviada com sucesso!",
                "id_solicitacao": nova_sol.id_solicitacao,
                "status": nova_sol.status,
                "data_solicitacao": nova_sol.data_solicitacao.isoformat() if nova_sol.data_solicitacao else None
            }), 201

        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao enviar solicitação: {str(e)}"}), 500

    # GET: Lista solicitações recebidas ou enviadas
    fk_id_destinatario = request.args.get('fk_id_destinatario', type=int)
    fk_id_remetente = request.args.get('fk_id_remetente', type=int)
    status = request.args.get('status', '').strip().upper()

    try:
        query = db_session.query(Solicitacao_conversa)
        if fk_id_destinatario:
            query = query.filter_by(fk_id_destinatario=fk_id_destinatario)
        if fk_id_remetente:
            query = query.filter_by(fk_id_remetente=fk_id_remetente)
        if status:
            query = query.filter_by(status=status)

        resultados = query.order_by(Solicitacao_conversa.data_solicitacao.desc()).all()

        lista = [{
            "id_solicitacao": s.id_solicitacao,
            "fk_id_remetente": s.fk_id_remetente,
            "fk_id_destinatario": s.fk_id_destinatario,
            "status": s.status,
            "data_solicitacao": s.data_solicitacao.isoformat() if s.data_solicitacao else None,
            "data_resposta": s.data_resposta.isoformat() if s.data_resposta else None
        } for s in resultados]

        return jsonify({"solicitacoes": lista, "total": len(lista)}), 200
    except Exception as e:
        return jsonify({"erro": f"Erro ao listar solicitações: {str(e)}"}), 500

@app.route('/solicitacoes_conversas/<int:id_solicitacao>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_solicitacao_conversa(id_solicitacao):
    sol = db_session.query(Solicitacao_conversa).filter_by(id_solicitacao=id_solicitacao).first()
    if not sol:
        return jsonify({"erro": "Solicitação de conversa não encontrada."}), 404

    if request.method == 'PUT':
        try:
            dados = request.get_json(silent=True) or {}
            novo_status = (dados.get('status') or '').strip().upper()

            if novo_status not in ['ACEITA', 'RECUSADA', 'PENDENTE']:
                return jsonify({"erro": "Status inválido. Use 'ACEITA', 'RECUSADA' ou 'PENDENTE'."}), 400

            status_anterior = sol.status
            sol.status = novo_status
            sol.data_resposta = datetime.now()

            id_conversa_criada = None

            # Se foi aceita agora, cria automaticamente a conversa privada e adiciona os dois usuários
            if novo_status == 'ACEITA' and status_anterior != 'ACEITA':
                nova_conv = Conversa_privada(status='ATIVO')
                db_session.add(nova_conv)
                db_session.flush()

                db_session.add_all([
                    Participante_conversa(fk_id_conversa=nova_conv.id_conversa_privada, fk_id_usuario=sol.fk_id_remetente, status='ATIVO'),
                    Participante_conversa(fk_id_conversa=nova_conv.id_conversa_privada, fk_id_usuario=sol.fk_id_destinatario, status='ATIVO')
                ])
                id_conversa_criada = nova_conv.id_conversa_privada

            db_session.commit()

            resposta = {
                "mensagem": f"Solicitação marcada como '{novo_status}'.",
                "id_solicitacao": sol.id_solicitacao,
                "status": sol.status,
                "data_resposta": sol.data_resposta.isoformat()
            }
            if id_conversa_criada:
                resposta["id_conversa_privada_criada"] = id_conversa_criada

            return jsonify(resposta), 200

        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao responder solicitação: {str(e)}"}), 500

    elif request.method == 'DELETE':
        try:
            db_session.delete(sol)
            db_session.commit()
            return jsonify({"mensagem": "Solicitação deletada com sucesso!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao deletar solicitação: {str(e)}"}), 500

    return jsonify({"erro": "Método não permitido."}), 405

@app.route('/mensagens', methods=['GET', 'POST'])
@jwt_required()
def api_mensagens():
    if request.method == 'POST':
        try:
            dados = request.get_json(silent=True) or {}
            fk_id_usuario = dados.get('fk_id_usuario')
            fk_id_sala = dados.get('fk_id_sala')
            fk_id_conversa = dados.get('fk_id_conversa')
            conteudo = (dados.get('conteudo') or '').strip()

            if not fk_id_usuario or not conteudo:
                return jsonify({"erro": "Campos obrigatórios: 'fk_id_usuario' e 'conteudo'."}), 400

            if not fk_id_sala and not fk_id_conversa:
                return jsonify({"erro": "Informe 'fk_id_sala' ou 'fk_id_conversa'."}), 400

            usuario = db_session.query(Usuario).filter_by(id_usuario=fk_id_usuario).first()
            if not usuario:
                return jsonify({"erro": f"Usuário ID '{fk_id_usuario}' não encontrado."}), 404

            nova_msg = Mensagem(
                fk_id_usuario=fk_id_usuario,
                fk_id_sala=fk_id_sala,
                fk_id_conversa=fk_id_conversa,
                conteudo=conteudo,
                status='ENVIADA'
            )

            db_session.add(nova_msg)
            db_session.commit()

            return jsonify({
                "mensagem": "Mensagem enviada com sucesso!",
                "id_mensagem": nova_msg.id_mensagem,
                "fk_id_usuario": nova_msg.fk_id_usuario,
                "autor": usuario.nome,
                "fk_id_sala": nova_msg.fk_id_sala,
                "fk_id_conversa": nova_msg.fk_id_conversa,
                "conteudo": nova_msg.conteudo,
                "status": nova_msg.status,
                "data_envio": nova_msg.data_envio.isoformat() if nova_msg.data_envio else None
            }), 201

        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao enviar mensagem: {str(e)}"}), 500

    page = request.args.get('page', 1, type=int)
    per_page = 20
    fk_id_sala = request.args.get('fk_id_sala', type=int)
    fk_id_conversa = request.args.get('fk_id_conversa', type=int)

    try:
        query = db_session.query(Mensagem, Usuario).join(
            Usuario, Mensagem.fk_id_usuario == Usuario.id_usuario
        )

        if fk_id_sala:
            query = query.filter(Mensagem.fk_id_sala == fk_id_sala)
        if fk_id_conversa:
            query = query.filter(Mensagem.fk_id_conversa == fk_id_conversa)

        total = query.count()
        resultados = query.order_by(Mensagem.data_envio.asc()).offset((page - 1) * per_page).limit(per_page).all()

        lista = [{
            "id_mensagem": m.id_mensagem,
            "fk_id_usuario": m.fk_id_usuario,
            "autor_nome": u.nome,
            "autor_foto": u.foto_perfil,
            "fk_id_sala": m.fk_id_sala,
            "fk_id_conversa": m.fk_id_conversa,
            "conteudo": m.conteudo,
            "status": m.status,
            "data_envio": m.data_envio.isoformat() if m.data_envio else None
        } for m, u in resultados]

        return jsonify({
            "mensagens": lista,
            "current_page": page,
            "total_pages": (total + per_page - 1) // per_page,
            "total_registros": total
        }), 200
    except Exception as e:
        return jsonify({"erro": f"Erro ao listar mensagens: {str(e)}"}), 500


@app.route('/mensagens/<int:id_mensagem>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_mensagem(id_mensagem):
    msg = db_session.query(Mensagem).filter_by(id_mensagem=id_mensagem).first()
    if not msg:
        return jsonify({"erro": "Mensagem não encontrada."}), 404

    if request.method == 'PUT':
        try:
            dados = request.get_json(silent=True) or {}
            if 'conteudo' in dados and dados['conteudo'].strip():
                msg.conteudo = dados['conteudo'].strip()
            if 'status' in dados and dados['status']:
                msg.status = dados['status'].strip().upper()
            db_session.commit()
            return jsonify({"mensagem": "Mensagem atualizada com sucesso!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao atualizar mensagem: {str(e)}"}), 500

    elif request.method == 'DELETE':
        try:
            db_session.delete(msg)
            db_session.commit()
            return jsonify({"mensagem": "Mensagem deletada com sucesso!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao deletar mensagem: {str(e)}"}), 500

    return jsonify({"erro": "Método não permitido."}), 405

@app.route('/bloqueios_usuarios', methods=['GET', 'POST'])
@jwt_required()
def api_bloqueios_usuarios():
    if request.method == 'POST':
        try:
            dados = request.get_json(silent=True) or {}
            fk_id_bloqueador = dados.get('fk_id_bloqueador')
            fk_id_bloqueado = dados.get('fk_id_bloqueado')
            motivo = dados.get('motivo')

            if not fk_id_bloqueador or not fk_id_bloqueado:
                return jsonify({"erro": "Campos obrigatórios: 'fk_id_bloqueador' e 'fk_id_bloqueado'."}), 400

            if fk_id_bloqueador == fk_id_bloqueado:
                return jsonify({"erro": "Não é possível bloquear a si mesmo."}), 400

            existente = db_session.query(Bloqueio_usuario).filter_by(
                fk_id_bloqueador=fk_id_bloqueador,
                fk_id_bloqueado=fk_id_bloqueado
            ).first()

            if existente:
                return jsonify({"erro": "Este usuário já está bloqueado."}), 409

            novo_bloqueio = Bloqueio_usuario(
                fk_id_bloqueador=fk_id_bloqueador,
                fk_id_bloqueado=fk_id_bloqueado,
                motivo=motivo
            )
            db_session.add(novo_bloqueio)
            db_session.commit()

            return jsonify({
                "mensagem": "Usuário bloqueado com sucesso!",
                "fk_id_bloqueador": novo_bloqueio.fk_id_bloqueador,
                "fk_id_bloqueado": novo_bloqueio.fk_id_bloqueado,
                "motivo": novo_bloqueio.motivo,
                "data_bloqueio": novo_bloqueio.data_bloqueio.isoformat() if novo_bloqueio.data_bloqueio else None
            }), 201

        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao bloquear usuário: {str(e)}"}), 500

    fk_id_bloqueador = request.args.get('fk_id_bloqueador', type=int)
    try:
        query = db_session.query(Bloqueio_usuario, Usuario).join(
            Usuario, Bloqueio_usuario.fk_id_bloqueado == Usuario.id_usuario
        )
        if fk_id_bloqueador:
            query = query.filter(Bloqueio_usuario.fk_id_bloqueador == fk_id_bloqueador)

        resultados = query.all()
        lista = [{
            "fk_id_bloqueador": b.fk_id_bloqueador,
            "fk_id_bloqueado": b.fk_id_bloqueado,
            "nome_bloqueado": u.nome,
            "motivo": b.motivo,
            "data_bloqueio": b.data_bloqueio.isoformat() if b.data_bloqueio else None
        } for b, u in resultados]

        return jsonify({"bloqueios": lista, "total": len(lista)}), 200
    except Exception as e:
        return jsonify({"erro": f"Erro ao listar bloqueios: {str(e)}"}), 500


@app.route('/bloqueios_usuarios/<int:fk_id_bloqueador>/<int:fk_id_bloqueado>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_bloqueio_usuario(fk_id_bloqueador, fk_id_bloqueado):
    bloqueio = db_session.query(Bloqueio_usuario).filter_by(
        fk_id_bloqueador=fk_id_bloqueador,
        fk_id_bloqueado=fk_id_bloqueado
    ).first()

    if not bloqueio:
        return jsonify({"erro": "Registro de bloqueio não encontrado."}), 404

    if request.method == 'PUT':
        try:
            dados = request.get_json(silent=True) or {}
            if 'motivo' in dados:
                bloqueio.motivo = dados['motivo']
            db_session.commit()
            return jsonify({"mensagem": "Bloqueio atualizado com sucesso!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao atualizar bloqueio: {str(e)}"}), 500

    elif request.method == 'DELETE':
        try:
            db_session.delete(bloqueio)
            db_session.commit()
            return jsonify({"mensagem": "Usuário desbloqueado com sucesso!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao desbloquear usuário: {str(e)}"}), 500

    return jsonify({"erro": "Método não permitido."}), 405

@app.route('/denuncias', methods=['GET', 'POST'])
@jwt_required()
def api_denuncias():
    if request.method == 'POST':
        try:
            dados = request.get_json(silent=True) or {}
            fk_id_usuario = dados.get('fk_id_usuario')
            tipo_alvo = (dados.get('tipo_alvo') or '').strip().upper()
            id_alvo = dados.get('id_alvo')
            motivo = (dados.get('motivo') or '').strip()
            descricao = dados.get('descricao')

            if not all([fk_id_usuario, tipo_alvo, id_alvo is not None, motivo]):
                return jsonify({"erro": "Campos obrigatórios: 'fk_id_usuario', 'tipo_alvo', 'id_alvo' e 'motivo'."}), 400

            nova_denuncia = Denuncia(
                fk_id_usuario=fk_id_usuario,
                tipo_alvo=tipo_alvo,
                id_alvo=id_alvo,
                motivo=motivo,
                descricao=descricao,
                status='PENDENTE'
            )
            db_session.add(nova_denuncia)
            db_session.commit()

            return jsonify({
                "mensagem": "Denúncia registrada com sucesso!",
                "id_denuncia": nova_denuncia.id_denuncia,
                "status": nova_denuncia.status,
                "data_denuncia": nova_denuncia.data_denuncia.isoformat() if nova_denuncia.data_denuncia else None
            }), 201

        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao registrar denúncia: {str(e)}"}), 500

    status = request.args.get('status', '').strip().upper()
    tipo_alvo = request.args.get('tipo_alvo', '').strip().upper()

    try:
        query = db_session.query(Denuncia)
        if status:
            query = query.filter_by(status=status)
        if tipo_alvo:
            query = query.filter_by(tipo_alvo=tipo_alvo)

        resultados = query.order_by(Denuncia.data_denuncia.desc()).all()
        lista = [{
            "id_denuncia": d.id_denuncia,
            "fk_id_usuario": d.fk_id_usuario,
            "tipo_alvo": d.tipo_alvo,
            "id_alvo": d.id_alvo,
            "motivo": d.motivo,
            "descricao": d.descricao,
            "status": d.status,
            "data_denuncia": d.data_denuncia.isoformat() if d.data_denuncia else None
        } for d in resultados]

        return jsonify({"denuncias": lista, "total": len(lista)}), 200
    except Exception as e:
        return jsonify({"erro": f"Erro ao listar denúncias: {str(e)}"}), 500


@app.route('/denuncias/<int:id_denuncia>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_denuncia(id_denuncia):
    denuncia = db_session.query(Denuncia).filter_by(id_denuncia=id_denuncia).first()
    if not denuncia:
        return jsonify({"erro": "Denúncia não encontrada."}), 404

    if request.method == 'PUT':
        try:
            dados = request.get_json(silent=True) or {}
            if 'status' in dados and dados['status']:
                denuncia.status = dados['status'].strip().upper()
            if 'descricao' in dados:
                denuncia.descricao = dados['descricao']
            db_session.commit()
            return jsonify({"mensagem": "Denúncia atualizada com sucesso!", "status": denuncia.status}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao atualizar denúncia: {str(e)}"}), 500

    elif request.method == 'DELETE':
        try:
            db_session.delete(denuncia)
            db_session.commit()
            return jsonify({"mensagem": "Denúncia deletada com sucesso!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao deletar denúncia: {str(e)}"}), 500

    return jsonify({"erro": "Método não permitido."}), 405

@app.route('/notificacoes', methods=['GET', 'POST'])
@jwt_required()
def api_notificacoes():
    if request.method == 'POST':
        try:
            dados = request.get_json(silent=True) or {}
            fk_id_usuario = dados.get('fk_id_usuario')
            tipo = (dados.get('tipo') or '').strip().upper()
            titulo = (dados.get('titulo') or '').strip()
            conteudo = (dados.get('conteudo') or '').strip()

            if not all([fk_id_usuario, tipo, titulo, conteudo]):
                return jsonify({"erro": "Campos obrigatórios: 'fk_id_usuario', 'tipo', 'titulo' e 'conteudo'."}), 400

            nova_notif = Notificacao(
                fk_id_usuario=fk_id_usuario,
                tipo=tipo,
                titulo=titulo,
                conteudo=conteudo,
                lida=0
            )
            db_session.add(nova_notif)
            db_session.commit()

            return jsonify({
                "mensagem": "Notificação criada com sucesso!",
                "id_notificacao": nova_notif.id_notificacao,
                "titulo": nova_notif.titulo,
                "lida": nova_notif.lida
            }), 201

        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao criar notificação: {str(e)}"}), 500

    fk_id_usuario = request.args.get('fk_id_usuario', type=int)
    lida = request.args.get('lida', type=int)

    try:
        query = db_session.query(Notificacao)
        if fk_id_usuario:
            query = query.filter_by(fk_id_usuario=fk_id_usuario)
        if lida is not None:
            query = query.filter_by(lida=lida)

        resultados = query.order_by(Notificacao.data_criacao.desc()).all()
        lista = [{
            "id_notificacao": n.id_notificacao,
            "fk_id_usuario": n.fk_id_usuario,
            "tipo": n.tipo,
            "titulo": n.titulo,
            "conteudo": n.conteudo,
            "lida": n.lida,
            "data_criacao": n.data_criacao.isoformat() if n.data_criacao else None
        } for n in resultados]

        return jsonify({"notificacoes": lista, "total": len(lista)}), 200
    except Exception as e:
        return jsonify({"erro": f"Erro ao listar notificações: {str(e)}"}), 500


@app.route('/notificacoes/<int:id_notificacao>', methods=['PUT', 'DELETE'])
@jwt_required()
def gerenciar_notificacao(id_notificacao):
    notif = db_session.query(Notificacao).filter_by(id_notificacao=id_notificacao).first()
    if not notif:
        return jsonify({"erro": "Notificação não encontrada."}), 404

    if request.method == 'PUT':
        try:
            dados = request.get_json(silent=True) or {}
            notif.lida = dados.get('lida', 1)
            db_session.commit()
            return jsonify({"mensagem": "Notificação atualizada com sucesso!", "lida": notif.lida}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao atualizar notificação: {str(e)}"}), 500

    elif request.method == 'DELETE':
        try:
            db_session.delete(notif)
            db_session.commit()
            return jsonify({"mensagem": "Notificação deletada com sucesso!"}), 200
        except Exception as e:
            db_session.rollback()
            return jsonify({"erro": f"Erro ao deletar notificação: {str(e)}"}), 500

    return jsonify({"erro": "Método não permitido."}), 405


print("\nROTAS REGISTRADAS NO RENDER:")

for regra in app.url_map.iter_rules():
    if "recuperar-senha" in regra.rule:
        print(regra.rule, regra.methods)

inicializar_banco()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)