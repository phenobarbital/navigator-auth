import logging
from typing import Optional
from collections.abc import Callable
from pathlib import Path
from aiohttp import web
from navconfig import config
from jinja2 import Environment, FileSystemLoader, TemplateError, TemplateNotFound

logger = logging.getLogger("navigator.templates")

#: Templates shipped with the package: the fallback for ``BASE_DIR/templates``.
TEMPLATES_DIR = Path(__file__).parent / "assets" / "templates"

jinja_config = {
    "enable_async": True,
    "extensions": ["jinja2.ext.i18n", "jinja2.ext.loopcontrols"],
}


class TemplateParser:
    """
    TemplateParser.

    This is a wrapper for the Jinja2 template engine.
    """

    def __init__(
        self,
        directory: Path,
        filters: Optional[list] = None,
        *,
        search_path: Optional[list[Path]] = None,
        **kwargs
    ):
        """Load templates from a primary directory and optional fallbacks."""
        self.template = None
        self.path = directory.resolve()
        self.filters = filters
        fallback_paths = [path.resolve() for path in (search_path or [])]
        if not self.path.exists() and not any(path.is_dir() for path in fallback_paths):
            raise RuntimeError(
                f"Notify: template directory {directory} does not exist"
            )
        self.config = {**jinja_config, **kwargs.get("config", {})}
        self.config["extensions"] = list(self.config["extensions"])
        template_debug = config.getboolean(
            "TEMPLATE_DEBUG", fallback=False
        )
        if template_debug is True:
            self.config["extensions"].append("jinja2.ext.debug")
        # creating loader:
        templateLoader = FileSystemLoader(
            searchpath=[str(self.path), *(str(path) for path in fallback_paths)]
        )
        # initialize the environment
        #
        # NOTE: templates are resolved at runtime via the FileSystemLoader
        # below; the environment is never fed back a precompiled bytecode
        # bundle (there is no ModuleLoader). A previous implementation called
        # ``env.compile_templates(target=self.path/".compiled", zip="deflated")``
        # here, which wrote an ~800 KB zip that nothing ever read. Worse, the
        # target lived *inside* the loader's search path, so on any subsequent
        # init the loader listed ``.compiled`` as a template and tried to read
        # the binary zip as UTF-8 (UnicodeDecodeError); and under a multi-worker
        # server (e.g. gunicorn -w N) the workers raced writing/reading that one
        # shared file, tearing it mid-write. Both failures were re-raised
        # fatally, crash-looping the process. The precompile step is pure dead
        # work, so it is removed entirely.
        try:
            self.env: Optional[Environment] = Environment(
                loader=templateLoader, **self.config
            )
        except Exception as err:
            raise RuntimeError(
                f"Notify: Error loading Template Environment: {err}"
            ) from err
        ### adding custom filters:
        if self.filters is not None:
            self.env.filters.update(self.filters)

    def get_template(self, filename: str):
        """
        Get a template from Template Environment using the Filename.
        """
        try:
            self.template = self.env.get_template(str(filename))
            return self.template
        except TemplateNotFound as ex:
            raise FileNotFoundError(
                f"Template cannot be found: {filename}"
            ) from ex
        except Exception as ex:
            raise RuntimeError(
                f"Error parsing Template {filename}: {ex}"
            ) from ex

    @property
    def environment(self):
        return self.env

    def add_filter(self, func: Callable, name: Optional[str] = None) -> None:
        """add_filter.
        Register a custom function as Template Filter.
        """
        if name is not None:
            filter_name = name
        elif callable(func):
            filter_name = name.__name__
        else:
            raise TypeError(f"Template Filter must be a callable function: {func!r}")
        self.env.filters[filter_name] = func

    def render(self, filename: str, params: Optional[dict] = None) -> str:
        if not params:
            params = {}
        result = None
        try:
            self.template = self.env.get_template(str(filename))
            result = self.template.render(**params)
            return result
        except Exception as err:
            raise RuntimeError(
                f"Notify: Error rendering template: {filename}, error: {err}"
            ) from err

    async def render_async(self, filename: str, params: Optional[dict] = None) -> str:
        """Render.
        Renders a Jinja2 template using async-await syntax.
        """
        result = None
        if not params:
            params = {}
        try:
            template = self.env.get_template(str(filename))
            result = await template.render_async(**params)
            return result
        except TemplateError as ex:
            raise ValueError(
                f"Template parsing error, template: {filename}: {ex}"
            ) from ex
        except Exception as err:
            raise RuntimeError(
                f"NAV: Error rendering: {filename}, error: {err}"
            ) from err

    async def view(
        self,
        filename: str,
        params: Optional[dict] = None,
        content_type: str = 'text/html',
        charset: Optional[str] = "utf-8",
        status: int = 200,
    ) -> web.Response:
        """view.
        description: view Method can return a Web Response from a Template content.
        Args:
            filename (str): Template name in template directory.
            params (Optional[dict]): Params passed to Template. Defaults to None.
            content_type (str): Content Type of the Response. Defaults to 'text/html'.
            charset (Optional[str], optional): Charset of View. Defaults to "utf-8".
            status (int, optional): Optional HTTP method status. Defaults to 200 (OK).

        Raises:
            web.HTTPNotFound: When Template is missing or can't be parsed.
            web.HTTPBadRequest: When Template cannot be rendered.

        Returns:
            web.Response: an HTTP Web Response with Template result in the Body.
        """
        if not params:
            params = {}
        args = {
            "content_type": content_type,
            "headers": {
                'X-TEMPLATE': filename
            }
        }
        try:
            template = self.env.get_template(str(filename))
        except Exception as ex:
            # The detail stays in the log: it holds server paths, and its line
            # breaks are not valid in a reason phrase or a header.
            logger.error("Missing or wrong template %s: %s", filename, ex)
            raise web.HTTPNotFound(reason=f"Missing or wrong template: {filename}", **args) from ex
        ## processing the template:
        try:
            result = await template.render_async(**params)
            response = {
                "content_type": content_type,
                "charset": charset,
                "status": status,
                "body": result
            }
            return web.Response(**response)
        except Exception as ex:
            logger.exception("Error rendering template %s", filename)
            raise web.HTTPBadRequest(reason=f"Error rendering template: {filename}", **args) from ex
