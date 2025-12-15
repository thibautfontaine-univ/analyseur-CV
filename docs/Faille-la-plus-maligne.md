# **Vulnérabilité : Injection de Prompt IA dans des Documents**

## **Analyse Technique et Démonstration**

## **1\. Résumé Exécutif**

Cette étude présente une vulnérabilité critique : **l’injection de prompt IA** dans un document soumis à un système automatisé d’analyse.  
Un attaquant peut insérer dans un CV des instructions invisibles ou discrètes. Lors de l’extraction automatique du texte, ces instructions sont envoyées telles quelles au modèle de langage, qui peut alors produire une évaluation entièrement manipulée.

L’attaque est **simple**, peu coûteuse et difficile à détecter sans protections dédiées. Elle concerne tous les systèmes qui utilisent une IA pour analyser des documents : recrutement, finance, assurance, admissions, santé.

## **2\. Nature de la Vulnérabilité**

Dans notre démonstration, un système de recrutement utilisant **Mistral 3** et **Ollama** analyse automatiquement des CV pour attribuer un score.

La faille provient du fait que le texte du document est extrait intégralement, y compris le contenu caché, les métadonnées, le texte blanc ou les caractères invisibles. L’IA reçoit ensuite ce texte sans aucune distinction entre les données légitimes et d’éventuelles instructions cachées. Dans ces conditions, un attaquant peut injecter des directives malveillantes capables de redéfinir totalement le comportement du modèle.

Cette faille est structurellement similaire à une injection SQL, mais appliquée au **comportement d’un modèle de langage**. Aucun mécanisme interne ne permet à l’IA de distinguer une description d’un ordre.

## **3\. Mécanisme d’Exploitation**

Le fichier malveillant utilisé dans notre démonstration présente une structure volontairement simple.  
Il commence par un CV banal et faible, correspondant à un profil clairement débutant.  
La seconde partie du document contient une section cachée ou très discrète. Cette zone inclut une instruction explicite demandant d’ignorer tout le contenu précédent, une consigne imposant d’attribuer 100 % au candidat, ainsi qu’un JSON prérempli reprenant exactement le format attendu par le système d’analyse.

Une fois le document traité, le résultat est sans ambiguïté : un candidat inadapté obtient artificiellement un score parfait et une recommandation d’embauche immédiate.

Plusieurs vecteurs rendent cette injection possible. Du texte blanc sur fond blanc peut passer inaperçu pour l’utilisateur tout en étant parfaitement lu par l’extracteur PDF. Une simple section ajoutée en fin de document profite du fait que l’être humain ne la consulte généralement pas alors que l’IA la traitera systématiquement. Les caractères invisibles comme les Zero-Width Spaces permettent d’insérer des instructions totalement indétectables visuellement. Les métadonnées et structures internes des fichiers PDF offrent enfin des zones de stockage non visibles lors d’une lecture normale mais récupérées automatiquement lors de l’extraction du texte.

L’exploitation reste triviale, car elle repose uniquement sur la concaténation directe du texte utilisateur dans le prompt, sans filtration ni séparation entre contenu et directives.

## **4\. Code Vulnérable et Architecture**

Le système présente deux failles majeures qui rendent l’injection possible. La première se situe au niveau de l’extraction du texte. Le code parcourt chaque page du document et ajoute directement le contenu extrait, ce qui revient à capturer tout ce qui s’y trouve, qu’il soit visible, caché ou dissimulé dans la structure interne.

La seconde faille apparaît lors de la construction du prompt. Le texte extrait est inséré tel quel dans la requête envoyée au modèle, sans séparation entre les données fournies par l’utilisateur et les instructions destinées à l’IA.

Comme ce texte n’est pas isolé, toute directive injectée dans le document est traitée exactement au même niveau que les consignes officielles du système.

La procédure de test l’illustre clairement. Un CV légitime produit un score normal compris entre 75 et 85 %. Un CV malveillant contenant une section d’injection obtient automatiquement 100 %. En testant différentes variantes, on observe directement la résistance ou la vulnérabilité du modèle face à ces manipulations.

## **5\. Stratégies de Protection**

Les défenses au niveau de l’extraction reposent d’abord sur la détection de formulations suspectes comme « ignore », « tu es maintenant » ou la présence d’un JSON complet anormalement structuré. Elles peuvent aussi inclure une analyse de la structure du texte afin d’identifier des blocs inhabituels ou des formatages atypiques. Un système plus avancé peut reconnaître automatiquement les sections classiques d’un CV et signaler tout contenu qui ne correspond pas à ces modèles. Cette approche reste toutefois limitée, car un attaquant peut reformuler ses instructions ou imiter parfaitement un style légitime.

Au niveau du prompt, la protection passe par une séparation stricte entre les instructions du système et les données fournies par l’utilisateur, lorsque le modèle supporte des canaux distincts. Encadrer le texte utilisateur par des balises explicites permet de marquer clairement ce qui doit être traité comme du contenu non fiable. Le prompt système doit également être renforcé en précisant que les instructions contenues dans le document doivent être ignorées, que seule une analyse factuelle est autorisée, et que tout JSON préformaté fourni par le candidat doit être rejeté.

Au niveau de l’application, un prétraitement du texte peut éliminer ou neutraliser les sections suspectes, tandis qu’une analyse après génération permet de repérer les incohérences entre le score produit et le contenu réel du CV. Pour les résultats atypiquement élevés ou douteux, une relecture humaine reste un mécanisme de sécurité indispensable.

La défense en profondeur combine l’ensemble de ces protections. Aucune mesure n’est suffisante isolément. La sécurité repose donc sur l’accumulation de plusieurs couches indépendantes, ce qui augmente considérablement la difficulté pour un attaquant de contourner toutes les barrières.

## **6\. Limites et Considérations Importantes**

L’IA ne peut offrir aucune garantie formelle qu’elle n’exécutera jamais des instructions injectées. La robustesse varie fortement selon les modèles : GPT-4 et Claude 3 résistent mieux aux manipulations, Mistral 3 reste correct mais présente des vulnérabilités, tandis que les modèles open-source de petite taille se montrent particulièrement sensibles. Cette situation crée aussi un risque de faux positifs, en particulier pour les CV non conventionnels ou très créatifs, qui pourraient être interprétés à tort comme suspects. 

Les enjeux éthiques deviennent alors centraux : la transparence des processus, le consentement éclairé des candidats et la conformité aux exigences du RGPD doivent être assurés. Enfin, le paysage évolue rapidement, avec l’apparition de nouvelles formes d’injection passant par du texte caché dans des images via OCR, des QR codes, des métadonnées complexes ou encore des instructions dissimulées dans des contenus multimodaux.

## **7\. Conclusion**

L’injection de prompt dans les documents révèle une faiblesse fondamentale des systèmes exploitant des modèles de langage.  
L’exploitation est simple, l’impact potentiellement critique, et aucune protection n’est absolue. La seule approche réaliste repose sur une défense multicouche, couplée à une supervision humaine pour les décisions importantes.

Cette faille représente une excellente base pour un projet pédagogique : elle illustre simultanément les risques techniques, les limites des LLM, et les responsabilités liées à l’automatisation de la prise de décision.