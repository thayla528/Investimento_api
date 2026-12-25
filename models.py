
from sqlalchemy import (
    create_engine, ForeignKey, select, Numeric, Text,
    Column, Integer, String, DateTime, UniqueConstraint, Boolean
)
from sqlalchemy.orm import relationship, sessionmaker, scoped_session, declarative_base
from sqlalchemy.sql import func
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy import Date
import os


## CONEXÃO COM O BANCO DE DADOS

DATABASE_URL = os.getenv('DATABASE_URL')

if DATABASE_URL:
    DATABASE_URL = DATABASE_URL.replace(
        'postgres://',
        'postgresql+psycopg://',
        1
    )

    if DATABASE_URL.startswith('postgresql://'):
        DATABASE_URL = DATABASE_URL.replace(
            'postgresql://',
            'postgresql+psycopg://',
            1
        )

    engine = create_engine(DATABASE_URL, pool_pre_ping=True)

else:
    engine = create_engine(
        'sqlite:///investimento.db',
        echo=True
    )

Base = declarative_base()
db_session = scoped_session(sessionmaker(bind=engine))


## USUÁRIOS

class Usuario(Base):
    __tablename__ = 'usuarios'

    id_usuario = Column(Integer, primary_key=True, autoincrement=True)
    nome = Column(String(100), nullable=False)
    cpf = Column(String(100), nullable=False, unique=True)
    email = Column(String(100), nullable=False, unique=True)
    senha_hash = Column(String(255), nullable=False)
    perfil = Column(String(50), nullable=False, default='usuario')
    data_cadastro = Column(DateTime, nullable=False, server_default=func.now())
    last_login = Column(DateTime, nullable=True)
    telefone = Column(String(100), nullable=False)
    foto_perfil = Column(String(255), nullable=True)
    status = Column(String(100), nullable=True)
    biografia = Column(String(255), nullable=True)
    email_verificado = Column(Boolean, nullable=False, default=False)

    ## VERIFICAÇÃO DE E-MAIL

    email_token_hash = Column(String(64), nullable=True)
    email_token_expira_em = Column(DateTime, nullable=True)

    ## ALTERAÇÃO DE SENHA

    senha_pendente_hash = Column(String(255), nullable=True)
    senha_token_hash = Column(String(64), nullable=True)
    senha_token_expira_em = Column(DateTime, nullable=True)

    ## MÉTODOS DE SENHA

    def set_senha_hash(self, senha):
        self.senha_hash = generate_password_hash(senha)

    def check_password_hash(self, senha):
        return check_password_hash(self.senha_hash, senha)

    ## SERIALIZAÇÃO COMPLETA

    def serialize(self):
        return {
            "id_usuario": self.id_usuario,
            "nome": self.nome,
            "email": self.email,
            "perfil": self.perfil,
            "data_cadastro": self.data_cadastro.strftime("%d/%m/%Y %H:%M:%S") if self.data_cadastro else None,
            "cpf": self.cpf,
            "last_login": self.last_login.strftime("%d/%m/%Y %H:%M:%S") if self.last_login else None,
            "foto_perfil": self.foto_perfil,
            "status": self.status,
            "biografia": self.biografia,
            "telefone": self.telefone
        }

    ## SERIALIZAÇÃO PÚBLICA

    def serialize_public(self):
        return {
            "id_usuario": self.id_usuario,
            "nome": self.nome,
            "foto_perfil": self.foto_perfil,
            "biografia": self.biografia
        }


## EMPRESAS

class Empresa(Base):
    __tablename__ = 'empresas'

    id_empresa = Column(Integer, primary_key=True, autoincrement=True)
    nome_empresa = Column(String(255), nullable=False)
    ticker = Column(String(20), nullable=False, unique=True)
    setor = Column(String(100), nullable=True)
    tipo_acao = Column(String(50), nullable=True)
    valor_mercado = Column(Numeric(20, 2), nullable=True)
    patrimonio = Column(Numeric(20, 2), nullable=True)
    ativos = Column(Numeric(20, 2), nullable=True)
    lucro_liquido = Column(Numeric(20, 2), nullable=True)
    dividendos_12m = Column(Numeric(20, 2), nullable=True)
    payout = Column(Numeric(10, 2), nullable=True)
    dy = Column(Numeric(10, 2), nullable=True)
    roe = Column(Numeric(10, 2), nullable=True)
    roa = Column(Numeric(10, 2), nullable=True)
    roic = Column(Numeric(10, 2), nullable=True)
    divida = Column(Numeric(20, 2), nullable=True)
    relatorio = Column(Text, nullable=True)
    data_atualizacao = Column(DateTime, nullable=False, server_default=func.now(), onupdate=func.now())


## RELAÇÃO ENTRE USUÁRIOS E EMPRESAS

class Usuario_empresa(Base):
    __tablename__ = 'usuario_empresas'

    __table_args__ = (
        UniqueConstraint('fk_id_usuario', 'fk_id_empresa', name='uq_usuario_empresa'),
    )

    id_usuario_empresa = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)
    fk_id_empresa = Column(Integer, ForeignKey('empresas.id_empresa'), nullable=False)
    data_adicao = Column(DateTime, nullable=False, server_default=func.now())


## COTAÇÕES DE AÇÕES

class Cotacao(Base):
    __tablename__ = 'cotacoes'

    id_cotacao = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_empresa = Column(Integer, ForeignKey('empresas.id_empresa'), nullable=False)
    preco_abertura = Column(Numeric(18, 4), nullable=False)
    preco_fechamento = Column(Numeric(18, 4), nullable=False)
    preco_maximo = Column(Numeric(18, 4), nullable=False)
    preco_minimo = Column(Numeric(18, 4), nullable=False)
    volume_negociado = Column(Numeric(20, 2), nullable=False)
    data_cotacao = Column(DateTime, nullable=False)


## INDICADORES FINANCEIROS DAS EMPRESAS

class Indicador_financeiro(Base):
    __tablename__ = 'indicadores_financeiros'

    id_indicador = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_empresa = Column(Integer, ForeignKey('empresas.id_empresa'), nullable=False)
    roic = Column(Numeric(18, 4), nullable=False)
    roe = Column(Numeric(18, 4), nullable=False)
    roa = Column(Numeric(18, 4), nullable=False)
    divida = Column(Numeric(20, 2), nullable=False)
    patrimonio = Column(Numeric(20, 2), nullable=False)
    lucro_liquido = Column(Numeric(20, 2), nullable=False)
    payout = Column(Numeric(10, 2), nullable=False)
    data_adicao = Column(DateTime, nullable=False, server_default=func.now())


## INVESTIMENTOS

class Investimento(Base):
    __tablename__ = 'investimentos'

    id_investimento = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)
    categoria = Column(String(50), nullable=False)
    status_investimento = Column(String(100), nullable=False)
    data_criacao = Column(DateTime, nullable=False, server_default=func.now())


## INVESTIMENTOS EM AÇÕES

class Investimento_acao(Base):
    __tablename__ = 'investimentos_acoes'

    id_investimento_acao = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_empresa = Column(Integer, ForeignKey('empresas.id_empresa'), nullable=False)
    fk_id_investimento = Column(Integer, ForeignKey('investimentos.id_investimento'), nullable=False)
    num_acoes = Column(Numeric(20, 2), nullable=False)
    preco_acao = Column(Numeric(18, 4), nullable=False)
    lote = Column(Numeric(20, 2), nullable=False)
    data_compra = Column(DateTime, nullable=False)


## INVESTIMENTOS EM RENDA FIXA

class Renda_fixa(Base):
    __tablename__ = 'rendas_fixas'

    id_renda_fixa = Column(Integer, primary_key=True, autoincrement=True)

    fk_id_investimento = Column(
        Integer,
        ForeignKey('investimentos.id_investimento'),
        nullable=False
    )

    ## CARACTERÍSTICAS DO PRODUTO

    tipo = Column(String(100), nullable=False)
    indexador = Column(String(50), nullable=False)
    modalidade_taxa = Column(String(50), nullable=False)

    ## TAXAS CONTRATADAS

    taxa = Column(Numeric(20, 6), nullable=False)
    percentual_indexador = Column(Numeric(10, 6), nullable=True)

    ## PRAZO E LIQUIDEZ

    tempo = Column(Numeric(20, 2), nullable=False)
    liquidez = Column(String(50), nullable=False)
    data_aplicacao = Column(DateTime, nullable=False)
    data_carencia = Column(DateTime, nullable=True)
    data_vencimento = Column(DateTime, nullable=False)

    ## CONDIÇÕES ADICIONAIS

    emissor = Column(String(150), nullable=True)
    codigo_titulo = Column(String(100), nullable=True)
    convencao_calculo = Column(String(20), nullable=True)
    cupom_semestral = Column(Boolean, nullable=False, default=False)
    taxa_custodia = Column(Numeric(10, 6), nullable=True)
    taxa_administracao = Column(Numeric(10, 6), nullable=True)

    ## VALORES FINANCEIROS

    valor_investido = Column(Numeric(20, 2), nullable=False)
    lucro = Column(Numeric(20, 2), nullable=False)
    percentual_rentabilidade = Column(Numeric(20, 2), nullable=False)
    valor_final = Column(Numeric(20, 2), nullable=False)


## ÍNDICES ECONÔMICOS

class Indice_economico(Base):
    __tablename__ = 'indices_economicos'

    id_indice = Column(Integer, primary_key=True, autoincrement=True)
    codigo = Column(String(30), nullable=False, unique=True)
    nome = Column(String(100), nullable=False)
    periodicidade = Column(String(30), nullable=False)
    unidade_valor = Column(String(30), nullable=False)
    fonte = Column(String(150), nullable=False)

    data_atualizacao = Column(
        DateTime,
        nullable=False,
        server_default=func.now(),
        onupdate=func.now()
    )


## HISTÓRICO DOS ÍNDICES ECONÔMICOS

class Historico_indice(Base):
    __tablename__ = 'historicos_indices'

    __table_args__ = (
        UniqueConstraint(
            'fk_id_indice',
            'data_referencia',
            name='uq_indice_data'
        ),
    )

    id_historico_indice = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    fk_id_indice = Column(
        Integer,
        ForeignKey('indices_economicos.id_indice'),
        nullable=False
    )

    data_referencia = Column(Date, nullable=False)
    data_publicacao = Column(Date, nullable=True)
    valor = Column(Numeric(20, 10), nullable=False)
    fonte_registro = Column(String(150), nullable=False)

    data_coleta = Column(
        DateTime,
        nullable=False,
        server_default=func.now()
    )


## FAIXAS TRIBUTÁRIAS

class Faixa_tributaria(Base):
    __tablename__ = 'faixas_tributarias'

    id_faixa_tributaria = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    tipo_produto = Column(String(100), nullable=False)
    tipo_imposto = Column(String(20), nullable=False)
    perfil_investidor = Column(String(30), nullable=False, default='PF')
    prazo_min_dias = Column(Integer, nullable=False)
    prazo_max_dias = Column(Integer, nullable=True)
    aliquota = Column(Numeric(10, 6), nullable=False)
    base_calculo = Column(String(50), nullable=False)
    data_inicio_vigencia = Column(Date, nullable=False)
    data_fim_vigencia = Column(Date, nullable=True)


## HISTÓRICO DOS INVESTIMENTOS

class Historico_investimento(Base):
    __tablename__ = 'historicos_investimentos'

    id_historico_investimento = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_investimento = Column(Integer, ForeignKey('investimentos.id_investimento'), nullable=False)
    valor_atual = Column(Numeric(20, 2), nullable=False)
    valor_anterior = Column(Numeric(20, 2), nullable=False)
    valor_investido = Column(Numeric(20, 2), nullable=False)
    lucro = Column(Numeric(20, 2), nullable=False)
    rentabilidade_percentual = Column(Numeric(20, 2), nullable=False)
    data_registro = Column(DateTime, nullable=False, server_default=func.now())


## COTAÇÕES DE TÍTULOS PÚBLICOS

class Cotacao_titulo_publico(Base):
    __tablename__ = 'cotacoes_titulos_publicos'

    __table_args__ = (
        UniqueConstraint(
            'codigo_titulo',
            'data_referencia',
            name='uq_titulo_data'
        ),
    )

    id_cotacao_titulo = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    codigo_titulo = Column(String(100), nullable=False)
    data_referencia = Column(Date, nullable=False)
    preco_compra_unitario = Column(Numeric(20, 8), nullable=True)
    preco_venda_unitario = Column(Numeric(20, 8), nullable=True)
    taxa_compra_anual = Column(Numeric(20, 8), nullable=True)
    taxa_venda_anual = Column(Numeric(20, 8), nullable=True)
    fonte = Column(String(150), nullable=False)


## MOVIMENTAÇÕES DE RENDA FIXA

class Movimentacao_renda_fixa(Base):
    __tablename__ = 'movimentacoes_renda_fixa'

    id_movimentacao = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    fk_id_renda_fixa = Column(
        Integer,
        ForeignKey('rendas_fixas.id_renda_fixa'),
        nullable=False
    )

    tipo = Column(String(50), nullable=False)
    valor = Column(Numeric(20, 2), nullable=False)
    data_movimentacao = Column(DateTime, nullable=False)
    descricao = Column(String(255), nullable=True)

    data_registro = Column(
        DateTime,
        nullable=False,
        server_default=func.now()
    )


## SIMULAÇÕES DE RENDA FIXA

class Simulacao_renda_fixa(Base):
    __tablename__ = 'simulacoes_renda_fixa'

    id_simulacao_renda_fixa = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    fk_id_renda_fixa = Column(
        Integer,
        ForeignKey('rendas_fixas.id_renda_fixa'),
        nullable=False
    )

    modo = Column(String(30), nullable=False)
    data_base = Column(Date, nullable=False)

    ## PREMISSAS DE PROJEÇÃO

    cdi_projetado = Column(Numeric(10, 6), nullable=True)
    ipca_projetado = Column(Numeric(10, 6), nullable=True)
    selic_projetada = Column(Numeric(10, 6), nullable=True)
    observacao = Column(Text, nullable=True)

    data_criacao = Column(
        DateTime,
        nullable=False,
        server_default=func.now()
    )


## CENÁRIOS DE RESGATE DE RENDA FIXA

class Cenario_resgate_renda_fixa(Base):
    __tablename__ = 'cenarios_resgate_renda_fixa'

    __table_args__ = (
        UniqueConstraint(
            'fk_id_simulacao_renda_fixa',
            'data_resgate',
            name='uq_simulacao_data_resgate'
        ),
    )

    id_cenario_resgate = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    fk_id_simulacao_renda_fixa = Column(
        Integer,
        ForeignKey(
            'simulacoes_renda_fixa.id_simulacao_renda_fixa'
        ),
        nullable=False
    )

    data_resgate = Column(Date, nullable=False)
    status_resgate = Column(String(50), nullable=False)
    valor_bruto = Column(Numeric(20, 2), nullable=True)
    imposto_ir = Column(Numeric(20, 2), nullable=True)
    imposto_iof = Column(Numeric(20, 2), nullable=True)
    custos = Column(Numeric(20, 2), nullable=True)
    valor_liquido = Column(Numeric(20, 2), nullable=True)
    lucro_liquido = Column(Numeric(20, 2), nullable=True)
    rentabilidade_percentual = Column(Numeric(20, 6), nullable=True)
    origem_resultado = Column(String(30), nullable=True)
    observacao = Column(Text, nullable=True)


## HISTÓRICO DA CARTEIRA

class Historico_carteira(Base):
    __tablename__ = 'historicos_carteiras'

    id_historico_carteira = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_investimento = Column(Integer, ForeignKey('investimentos.id_investimento'), nullable=False)
    valor_total = Column(Numeric(20, 2), nullable=False)
    total_acoes = Column(Numeric(20, 2), nullable=False)
    lucro_total = Column(Numeric(20, 2), nullable=False)
    rentabilidade_total = Column(Numeric(20, 2), nullable=False)
    data_registro = Column(DateTime, nullable=False, server_default=func.now())


## SIMULAÇÕES GERAIS

class Simulacao(Base):
    __tablename__ = 'simulacoes'

    id_simulacao = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)
    nome_simulacao = Column(String(100), nullable=False)
    descricao = Column(Text, nullable=True)
    data_criacao = Column(DateTime, nullable=False, server_default=func.now())


## ITENS DAS SIMULAÇÕES

class Item_simulacao(Base):
    __tablename__ = 'itens_simulacoes'

    id_item_simulacao = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_simulacao = Column(Integer, ForeignKey('simulacoes.id_simulacao'), nullable=False)
    fk_id_empresa = Column(Integer, ForeignKey('empresas.id_empresa'), nullable=True)
    tipo_ativo = Column(String(50), nullable=False)
    valor_investido = Column(Numeric(20, 2), nullable=False)
    quantidade = Column(Numeric(20, 4), nullable=True)
    preco_unitario = Column(Numeric(18, 4), nullable=True)
    taxa = Column(Numeric(10, 2), nullable=True)
    prazo = Column(Integer, nullable=True)
    valor_final_estimado = Column(Numeric(20, 2), nullable=False)
    rentabilidade_estimada = Column(Numeric(10, 2), nullable=False)


## CATEGORIAS FINANCEIRAS

class Categoria_financeira(Base):
    __tablename__ = 'categorias_financeiras'

    id_categoria = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)
    nome = Column(String(100), nullable=False)
    tipo = Column(String(50), nullable=False)
    descricao = Column(String(255), nullable=True)


## MOVIMENTAÇÕES FINANCEIRAS

class Movimentacao_financeira(Base):
    __tablename__ = 'movimentacoes_financeiras'

    id_movimentacao = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)
    fk_id_categoria = Column(Integer, ForeignKey('categorias_financeiras.id_categoria'), nullable=False)
    tipo = Column(String(50), nullable=False)
    descricao = Column(String(255), nullable=True)
    valor = Column(Numeric(20, 2), nullable=False)
    data_movimentacao = Column(DateTime, nullable=False)
    data_registro = Column(DateTime, nullable=False, server_default=func.now())


## ORÇAMENTOS

class Orcamento(Base):
    __tablename__ = 'orcamentos'

    id_orcamento = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)
    fk_id_categoria = Column(Integer, ForeignKey('categorias_financeiras.id_categoria'), nullable=False)
    valor_limite = Column(Numeric(20, 2), nullable=False)
    mes_referencia = Column(Integer, nullable=False)
    ano_referencia = Column(Integer, nullable=False)


## METAS FINANCEIRAS

class Meta_financeira(Base):
    __tablename__ = 'metas_financeiras'

    id_meta = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)
    nome_meta = Column(String(100), nullable=False)
    descricao = Column(Text, nullable=True)
    valor_objetivo = Column(Numeric(20, 2), nullable=False)
    valor_atual = Column(Numeric(20, 2), nullable=False, default=0)
    data_inicio = Column(DateTime, nullable=False)
    data_limite = Column(DateTime, nullable=True)
    status = Column(String(50), nullable=False)


## APORTES DAS METAS

class Aporte_meta(Base):
    __tablename__ = 'aportes_metas'

    id_aporte = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_meta = Column(Integer, ForeignKey('metas_financeiras.id_meta'), nullable=False)
    valor = Column(Numeric(20, 2), nullable=False)
    data_aporte = Column(DateTime, nullable=False, server_default=func.now())
    descricao = Column(String(255), nullable=True)


## PLANEJAMENTO FINANCEIRO

class Planejamento_financeiro(Base):
    __tablename__ = 'planejamentos_financeiros'

    id_planejamento = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)
    renda_mensal = Column(Numeric(20, 2), nullable=False)
    gasto_mensal_estimado = Column(Numeric(20, 2), nullable=False)
    percentual_poupanca = Column(Numeric(10, 2), nullable=False)
    valor_reserva_emergencia = Column(Numeric(20, 2), nullable=False)

    data_atualizacao = Column(
        DateTime,
        nullable=False,
        server_default=func.now(),
        onupdate=func.now()
    )


## COMUNIDADE - POSTAGENS

class Postagem(Base):
    __tablename__ = 'postagens'

    id_postagem = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)
    texto_publicacao = Column(Text, nullable=False)
    visibilidade = Column(String(50), nullable=False, default='PUBLICO')
    data_publicacao = Column(DateTime, nullable=False, server_default=func.now())
    status = Column(String(50), nullable=False, default='ATIVO')


## COMUNIDADE - COMENTÁRIOS

class Comentario(Base):
    __tablename__ = 'comentarios'

    id_comentario = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)
    fk_id_postagem = Column(Integer, ForeignKey('postagens.id_postagem'), nullable=False)
    conteudo = Column(Text, nullable=False)
    data_comentario = Column(DateTime, nullable=False, server_default=func.now())


## COMUNIDADE - CURTIDAS

class Curtida(Base):
    __tablename__ = 'curtidas'

    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), primary_key=True)
    fk_id_postagem = Column(Integer, ForeignKey('postagens.id_postagem'), primary_key=True)
    data_curtida = Column(DateTime, nullable=False, server_default=func.now())


## COMUNIDADE - SALAS DE CHAT

class Sala_chat(Base):
    __tablename__ = 'salas_chat'

    id_sala = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)
    nome = Column(String(100), nullable=False)
    descricao = Column(String(255), nullable=True)
    status = Column(String(50), nullable=False, default='ATIVO')
    data_criacao = Column(DateTime, nullable=False, server_default=func.now())


## COMUNIDADE - PARTICIPANTES DAS SALAS

class Participante_sala(Base):
    __tablename__ = 'participantes_salas'

    fk_id_sala = Column(Integer, ForeignKey('salas_chat.id_sala'), primary_key=True)
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), primary_key=True)
    data_entrada = Column(DateTime, nullable=False, server_default=func.now())
    status = Column(String(50), nullable=False, default='ATIVO')


## COMUNIDADE - CONVERSAS PRIVADAS

class Conversa_privada(Base):
    __tablename__ = 'conversa_privada'

    id_conversa_privada = Column(Integer, primary_key=True, autoincrement=True)
    data_criacao = Column(DateTime, nullable=False, server_default=func.now())
    status = Column(String(50), nullable=False, default='ATIVO')


## COMUNIDADE - PARTICIPANTES DAS CONVERSAS

class Participante_conversa(Base):
    __tablename__ = 'participantes_conversas'

    fk_id_conversa = Column(Integer, ForeignKey('conversa_privada.id_conversa_privada'), primary_key=True)
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), primary_key=True)
    data_entrada = Column(DateTime, nullable=False, server_default=func.now())
    status = Column(String(50), nullable=False, default='ATIVO')


## COMUNIDADE - SOLICITAÇÕES DE CONVERSA

class Solicitacao_conversa(Base):
    __tablename__ = 'solicitacoes_conversas'

    id_solicitacao = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_remetente = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)
    fk_id_destinatario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)
    status = Column(String(50), nullable=False, default='PENDENTE')
    data_solicitacao = Column(DateTime, nullable=False, server_default=func.now())
    data_resposta = Column(DateTime, nullable=True)


## COMUNIDADE - MENSAGENS

class Mensagem(Base):
    __tablename__ = 'mensagens'

    id_mensagem = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)
    fk_id_sala = Column(Integer, ForeignKey('salas_chat.id_sala'), nullable=True)
    fk_id_conversa = Column(Integer, ForeignKey('conversa_privada.id_conversa_privada'), nullable=True)
    conteudo = Column(Text, nullable=False)
    data_envio = Column(DateTime, nullable=False, server_default=func.now())
    status = Column(String(50), nullable=False, default='ENVIADA')


## COMUNIDADE - BLOQUEIOS DE USUÁRIOS

class Bloqueio_usuario(Base):
    __tablename__ = 'bloqueios_usuarios'

    fk_id_bloqueador = Column(Integer, ForeignKey('usuarios.id_usuario'), primary_key=True)
    fk_id_bloqueado = Column(Integer, ForeignKey('usuarios.id_usuario'), primary_key=True)
    data_bloqueio = Column(DateTime, nullable=False, server_default=func.now())
    motivo = Column(String(255), nullable=True)


## COMUNIDADE - DENÚNCIAS

class Denuncia(Base):
    __tablename__ = 'denuncias'

    id_denuncia = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)
    tipo_alvo = Column(String(50), nullable=False)
    id_alvo = Column(Integer, nullable=False)
    motivo = Column(String(100), nullable=False)
    descricao = Column(Text, nullable=True)
    status = Column(String(50), nullable=False, default='PENDENTE')
    data_denuncia = Column(DateTime, nullable=False, server_default=func.now())


## COMUNIDADE - NOTIFICAÇÕES

class Notificacao(Base):
    __tablename__ = 'notificacoes'

    id_notificacao = Column(Integer, primary_key=True, autoincrement=True)
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)
    tipo = Column(String(50), nullable=False)
    titulo = Column(String(100), nullable=False)
    conteudo = Column(Text, nullable=False)
    lida = Column(Integer, nullable=False, default=0)
    data_criacao = Column(DateTime, nullable=False, server_default=func.now())


## INICIALIZAÇÃO DO BANCO DE DADOS

def inicializar_banco():
    Base.metadata.create_all(engine)


if __name__ == '__main__':
    inicializar_banco()
    print("Base de dados inicializado com sucesso!!!")
