# Plano Certo — ambiente de testes

Esta pasta contém o portal e a configuração `render.yaml` para criar um serviço web gratuito de testes no Render.

**Importante:** a aplicação atual usa SQLite local. O armazenamento do serviço gratuito do Render é efêmero, portanto cadastros podem desaparecer em reinícios ou novos deploys. Use exclusivamente dados fictícios. Não use este ambiente para operação real nem para dados pessoais de clientes.

Consulte `LEIA-ME-PUBLICACAO.txt` para o procedimento de publicação. A configuração cria inicialmente um endereço provisório `onrender.com`; o domínio `planocerto.tech` fica para a etapa de produção, após migrar o banco para PostgreSQL persistente e revisar segurança/LGPD.
